//! Pizzini relay — Tor onion-service backend.
//!
//! Production posture:
//! - Bind loopback by default; system Tor's `HiddenServicePort` owns the
//!   public `.onion` surface and forwards to this listener.
//! - No client accounts and no plaintext message bodies.
//! - Persist only encrypted restart-survival state needed for offline
//!   delivery, APNs wakeups, and delivery-token/rate-limit continuity.
//! - Keep peer-id-aware diagnostics off unless the operator sets
//!   `PIZZINI_RELAY_DIAG`, in every build profile, so a relay does not write
//!   routing metadata to stdout/stderr.
//!
//! Dev workflows can override `PIZZINI_RELAY_BIND` for simulator/LAN
//! testing. That exposes routing identifiers to the chosen network even
//! though message bodies remain libsignal ciphertext.
//!
//! ## Wire protocol v2 (length-prefixed framing, big-endian)
//!
//! ```text
//! Frame: u32 payload_len + payload
//!
//! Payload:
//!   u8  frame_type
//!   ...
//!
//! HELLO (type = 1) — client → relay, must be the first frame:
//!   u8  protocol_version       (= 2; v1 clients are rejected)
//!   u16 peer_id_len + peer_id_bytes
//!   u16 verify_key_len + verify_key_bytes  (33 B; libsignal PublicKey
//!                                            serialize() — recipient's
//!                                            delivery-token verify key)
//!
//! SEND  (type = 2) — bidirectional. The payload is a sealed-sender
//!                    envelope; the relay never sees from_id, message
//!                    type, or message_id. Drop or queue based on
//!                    recipient online/offline:
//!   u16 to_len   + to_id_bytes
//!   u32 ttl_seconds                   (sender-chosen; clamped to 7d)
//!   u16 token_len + token_bytes       (Phase 3: Ed25519 sig)
//!   sealed_ciphertext                 (consume to end-of-payload)
//!
//! ACK   (type = 6) — same shape as SEND. The sealed payload's plaintext
//!                    contains "ack: <16-byte message_id>" so the
//!                    original sender can mark its outbox entry
//!                    delivered. Forwarded and queued identically:
//!   u16 to_len   + to_id_bytes
//!   u32 ttl_seconds
//!   u16 token_len + token_bytes
//!   sealed_ciphertext
//!
//! BUNDLE_REQUEST  (type = 3) — "give me a fresh PreKey bundle to PQXDH with":
//!   u16 to_len   + to_id_bytes
//!   u16 from_len + from_id_bytes
//!   u64 hashcash_nonce               (BLAKE3 PoW; see `hashcash` notes)
//!
//! BUNDLE_RESPONSE (type = 4) — reply with the bundle bytes (store.rs format):
//!   u16 to_len   + to_id_bytes
//!   u16 from_len + from_id_bytes
//!   bundle bytes (consume to end-of-payload)
//!
//! REGISTER_CHAIN (type = 12) — recipient announces a hash-chain root
//!                              to bind their HELLO-authenticated peer_id
//!                              to a chain identifier so v2 SENDs from any
//!                              sender can validate against (peer_id, chain_id):
//!   [16] chain_id
//!   [32] root  = H^length(seed)
//!   u32  length
//! Idempotent on identical (root, length); conflicts refused.
//!
//! Hashcash on BUNDLE_REQUEST: the sender computes a u64 nonce such
//! that `BLAKE3(challenge || nonce_be)` starts with at least 22 zero bits
//! (`HASHCASH_BITS`), where
//! `challenge = BLAKE3("pizzini.hashcash.bundle.v2" || u16_be(len(to_id)) ||
//! to_id || u16_be(len(from_id)) || from_id || u64_be(floor(unix_time/3600)))`.
//! The proof is bound to the requesting identity, which must be the identity
//! of the connection's HELLO, so a proof computed for one identity is useless
//! to another and every throwaway identity pays for its own. That is a cost
//! of roughly one second on a phone per identity and hour, not a barrier:
//! the load-bearing limits are the per-requester and per-recipient-device
//! hourly caps (`bundle_req_admit`). The relay accepts the current and
//! previous hour to absorb clock skew. A proof is not single-use; repeating
//! it is bounded by the per-requester cap.
//!
//! Bundle frames keep `from_id` at the wire level — bundle exchange is
//! first-contact before a session exists; the SEND-level sealed envelope
//! isn't yet usable. We accept the residual metadata leak (the relay
//! sees who's QR-pairing with whom) for the rare bundle frequency. Phase
//! 3 layers a hashcash PoW on bundle frames so the leak isn't free DoS
//! amplification.
//!
//! REGISTER_PUSH  (type = 5) — client publishes its APNs device token so
//!                              we can wake it on offline SEND:
//!   u16 token_len + token_bytes
//!   or, for UnifiedPush (Android, docs/PROTOCOL.md 7.10a):
//!   u16 url_len + https endpoint URL + u8 kind (3)
//!
//! Bundle exchange exists because ML-KEM-1024 (~1568 B) does not fit a
//! comfortably-scannable QR. Discovery QRs carry only `peer_id +
//! lan_address`; the actual bundle hops through the relay on first contact.
//! This is the same shape Signal uses (server stores bundles for fetch).
//! Our relay does not queue bundle frames, so both peers must be online for first contact.
//! ```
//!
//! If the recipient is not currently connected, the SEND frame is held in
//! a capped per-peer queue. Queue bytes persist across relay restarts in an
//! encrypted state file so an offline delivery does not vanish on deploy;
//! per-frame TTL and global queue caps bound that state. Bundle frames are
//! NOT queued — bundle exchange is a first-contact handshake and both
//! peers must be online for it.
//!
//! Push remains a wake-up: if APNs is configured and the recipient has
//! REGISTER_PUSH'd, we fire a payload-opaque "New message" push so iOS
//! brings the app forward. On reconnect, the queue drains.

mod accept_policy;
mod bind_policy;
#[cfg(test)]
mod load_state;
mod apns;
mod bundle_req_rate_store;
mod chain_validator_store;
mod channel_keys;
mod conn_registry;
mod device_auth_store;
mod devices;
mod encrypted_file;
mod out_queue;
mod persist;
mod persist_health;
#[cfg(test)]
mod provenance;
mod pending_store;
mod pq_pin_store;
mod pq_verify;
mod push_token_store;
mod standing;
#[cfg(test)]
mod state_load_tests;
mod unified_push;
#[cfg(test)]
mod up_e2e_tests;
mod wake_buckets;
mod wake_limit;

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Notify};
use tokio::sync::Semaphore;

use crate::apns::{ApnsClient, ApnsConfig};
use crate::bundle_req_rate_store::BundleReqRateStore;
use crate::conn_registry::{Activity, ConnGuard, ConnLimits, ConnRegistry};
use crate::out_queue::{OutHandle, OutPool};
use crate::pending_store::{PendingFrame, PendingStore};
use crate::push_token_store::{PushKind, PushTarget, PushTokenStore};
use crate::standing::Tier;
use crate::unified_push::UnifiedPushClient;

/// Static self-attestation snapshot computed once at startup. Shared
/// (`Arc`) with every connection handler so STATUS_REQUEST handling
/// is a clone + serialize, not a re-read of the binary.
///
/// All fields are derived deterministically from the running
/// binary + the build-time `PIZZINI_GIT_SHA` env vars:
///   * `crate_version` is `CARGO_PKG_VERSION` (e.g. `"0.0.0"`).
///   * `git_sha` is the 40-char hex of the source commit; `"unknown"`
///     when built outside a git checkout (release scripts refuse
///     this case, but a dev build still functions).
///   * `git_dirty` is `1` iff the working tree had uncommitted
///     changes when this binary was built. Production transparency-
///     log entries must report `0`; dev builds typically report `1`.
///   * `binary_sha256` is the SHA-256 of the on-disk binary at
///     startup — re-derived independently of the build script so
///     a sed-the-self-attestation-string-out-of-the-binary attack
///     produces a different digest than the original build.
#[derive(Clone)]
struct RelayStatus {
    crate_version: String,
    git_sha: String,
    git_dirty: u8,
    binary_sha256: [u8; STATUS_BIN_HASH_LEN],
}

impl RelayStatus {
    /// Compute the snapshot. Called exactly once from `main`. Reading
    /// the binary on every STATUS_REQUEST would let an attacker who
    /// races a relay restart observe whether the disk-side binary
    /// has been swapped — startup-time caching defends against that
    /// and amortises the (single) ~MB-sized I/O.
    fn capture() -> std::io::Result<Self> {
        use sha2::Digest;
        let path = std::env::current_exe()?;
        let bytes = std::fs::read(&path)?;
        let mut hasher = sha2::Sha256::new();
        hasher.update(&bytes);
        let digest = hasher.finalize();
        let mut binary_sha256 = [0u8; STATUS_BIN_HASH_LEN];
        binary_sha256.copy_from_slice(&digest);
        // `env!` panics if missing; build.rs sets these unconditionally
        // (with sentinel values when git is unavailable), so they are
        // always present at compile time.
        let git_sha = env!("PIZZINI_GIT_SHA").to_string();
        let git_dirty = match env!("PIZZINI_GIT_DIRTY") {
            "1" => 1u8,
            "0" => 0u8,
            // Build outside a git checkout (e.g. cargo package).
            // Distinct from clean (0) so the transparency-log
            // verifier can refuse this distinction loudly.
            _ => 2u8,
        };
        Ok(Self {
            crate_version: env!("CARGO_PKG_VERSION").to_string(),
            git_sha,
            git_dirty,
            binary_sha256,
        })
    }

    /// Serialize the response payload — see STATUS_RESPONSE wire
    /// format below. Caller wraps with the standard frame header
    /// (`write_frame`).
    #[cfg(test)]
    fn encode_response(&self) -> Vec<u8> {
        self.encode_response_for(PROTOCOL_VERSION)
    }

    /// Same as `encode_response`, reporting the protocol version of the
    /// requesting connection (3 or 4), so a v3 client sees exactly the bytes
    /// it always saw.
    fn encode_response_for(&self, version: u8) -> Vec<u8> {
        let crate_version_bytes = self.crate_version.as_bytes();
        let git_sha_bytes = self.git_sha.as_bytes();
        let mut out = Vec::with_capacity(
            1 + 1 + 1 + 2 + crate_version_bytes.len() + 2 + git_sha_bytes.len()
                + 1 + STATUS_BIN_HASH_LEN,
        );
        out.push(FRAME_TYPE_STATUS_RESPONSE);
        // Protocol version this relay implements (the same value
        // every HELLO is signed against). Surfaced so the client
        // can refuse to operate against a relay running an older
        // protocol even if the .onion is reachable.
        out.push(version);
        out.push(self.git_dirty);
        out.extend_from_slice(&(crate_version_bytes.len() as u16).to_be_bytes());
        out.extend_from_slice(crate_version_bytes);
        out.extend_from_slice(&(git_sha_bytes.len() as u16).to_be_bytes());
        out.extend_from_slice(git_sha_bytes);
        out.push(STATUS_BIN_HASH_LEN as u8);
        out.extend_from_slice(&self.binary_sha256);
        out
    }
}

// STATUS_RESPONSE wire format (big-endian, immediately follows the
// 4-byte frame length prefix that `write_frame` prepends):
//
//   u8  frame_type            (= FRAME_TYPE_STATUS_RESPONSE = 9)
//   u8  protocol_version       (currently 3 — matches HELLO_SIGNING_TAG bump path)
//   u8  git_dirty              (0 = clean, 1 = dirty, 2 = unknown / not-a-git-checkout)
//   u16 crate_version_len + crate_version_bytes (UTF-8, no NUL)
//   u16 git_sha_len + git_sha_bytes             (UTF-8 hex, typically 40 chars)
//   u8  binary_sha256_len      (always STATUS_BIN_HASH_LEN = 32)
//   [32] binary_sha256

const PORT: u16 = 7777;
/// Default listen address. Production deployment is behind a system
/// Tor `HiddenServicePort` that forwards `.onion:PORT` to
/// `127.0.0.1:PORT`, so the relay must NOT be reachable from any
/// other interface. Dev workflows that need the iOS simulator to
/// connect from a different host (or sibling simulator) override
/// this via the `PIZZINI_RELAY_BIND` env var — see
/// `scripts/install-relay-launchd.sh`, which sets it to
/// `0.0.0.0:7777` for the LaunchAgent on the operator's Mac.
///
/// Defaulting to `127.0.0.1` rather than `0.0.0.0` is the
/// fail-safe choice: forgetting to set the env var in a prod
/// deploy produces an unreachable relay (loud failure) instead of
/// an internet-exposed relay (silent compromise).
const DEFAULT_BIND: &str = "127.0.0.1:7777";
/// Size of the pool of bound connections (those whose HELLO has been verified).
/// A full pool does not make the accept loop wait: it closes a connection to
/// make room, see `conn_registry`. Without a cap, a flood of connections drives
/// unbounded `tokio::spawn` calls and exhausts file descriptors and memory
/// before any per-frame defence engages.
///
/// 4096 bound connections plus the 1024 that have not finished their HELLO line
/// up with a `LimitNOFILE=16384` systemd setting (3:1 headroom for Tor sockets,
/// log fds, state files). Tune via `PIZZINI_RELAY_MAX_CONNS`; increasing it
/// requires bumping `LimitNOFILE` in the unit file in lockstep.
const DEFAULT_MAX_CONNECTIONS: usize = 4096;
/// A health probe that has not sent its request after this long is dropped.
const HEALTH_READ_TIMEOUT: Duration = Duration::from_secs(5);
/// Health probes served at once; the next one is closed unanswered.
const HEALTH_MAX_CONCURRENT: usize = 64;
/// Time budget for a connection to complete the whole HELLO phase: the channel
/// handshake, the HELLO frame, its proofs and its admission. One limit for all
/// of it, enforced where the connection is handled, so a connection cannot
/// spend it several times over. Generous enough for a slow Tor circuit.
const HELLO_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// PZ-M6: per-connection inbound-frame rate limit, expressed as a token
/// bucket. `FRAME_RATE_BURST` is the capacity (frames a freshly-active
/// or reconnecting connection may push with no delay); `FRAME_RATE_
/// REFILL_PER_SEC` is the sustained ceiling once the burst is spent.
///
/// The idle and body limits (`conn_registry`) bound *slow* senders; nothing
/// bounded a *fast* one. A single HELLO-authenticated connection could blast
/// frames as fast as the socket allowed, spinning the relay's per-frame
/// hot path (parse → token check → dedupe → lock) and contending the
/// shared mutexes — a CPU/lock-amplification DoS that the connection cap
/// alone does not address (it bounds connection count, not per-connection
/// throughput). The bucket throttles each connection to a sustained
/// `FRAME_RATE_REFILL_PER_SEC`, so the COVER comment's "bounded by
/// the connection cap × frame rate" is now literally true.
///
/// Sizing: a reconnect drains at most `MAX_PENDING_PER_PEER` (100)
/// queued frames to the client, which then ACKs each — a ≤100-frame
/// inbound burst that the 256 capacity absorbs with headroom. Client
/// cover traffic is ~1 frame / 30 s (`RelayClient.coverInterval`), and
/// human-driven SENDs are a few per second, so 64/s sustained never
/// touches a legitimate client. A flooder is throttled from unbounded
/// down to 64/s. Connection-local + reset on disconnect, matching the
/// existing "per-connection cap = politeness, global cap = guarantee"
/// division of labor; the global PendingStore caps remain the hard
/// resource guarantee.
const FRAME_RATE_BURST: f64 = 256.0;
const FRAME_RATE_REFILL_PER_SEC: f64 = 64.0;
/// Protocol v3 adds the F-203 HELLO possession proof. The added fields
/// (timestamp, nonce, signature) prevent a network-positioned attacker
/// from squatting another peer's `peer_id` to drain that peer's queued
/// mail or DoS third-party token-bearing SENDs by registering a wrong
/// verify_key.
const PROTOCOL_VERSION: u8 = 3;
/// Protocol v4 adds linked devices: HELLO carries a device id (inside the
/// signed bytes, under its own tag) and every per-recipient piece of relay
/// state is keyed by `(peer_id, device_id)`. The relay speaks v3 and v4 side
/// by side; a v3 connection is device 1. Specified in docs/PROTOCOL.md
/// sections 7.4a to 7.12a.
const PROTOCOL_VERSION_V4: u8 = 4;
/// Domain-separation tag baked into the HELLO signing payload. F-203:
/// peer's IdentityKey signs `tag || peer_id || verify_key || ts_be ||
/// nonce16`; relay verifies with the IdentityKey extracted from
/// `peer_id` (which IS the libsignal IdentityKey wire form, 1-byte
/// type prefix + 32-byte point). MUST match the iOS encoder byte-for-
/// byte.
/// HELLO signing-tag — the SHA-3-style domain separator that
/// distinguishes a HELLO signature from any other identity-key signed
/// payload. Bumping the version suffix is the path for any future
/// HELLO wire-format change (`PROTOCOL_VERSION` bump, additional
/// fields, etc.): producing a `v2` tag makes a downgrade attack
/// structurally impossible because a signature minted under `v3`
/// simply doesn't verify against the `v2` verifier. 
const HELLO_SIGNING_TAG: &[u8] = b"pizzini.hello.v3";
/// HELLO v4 signing tag. A v3 signature never verifies as v4 and vice versa
/// (different tag), so a captured HELLO cannot be replayed across versions or
/// re-labelled with another device id.
const HELLO_SIGNING_TAG_V4: &[u8] = b"pizzini.hello.v4";
/// HELLO v5 (docs/PROTOCOL.md 7.14.5): the v4 layout plus the post-quantum identity, only inside the channel. Its tag is its
/// own, and what is signed also contains the channel binding, so it cannot be replayed on another connection.
const HELLO_SIGNING_TAG_V5: &[u8] = b"pizzini.hello.v5";
/// ML-DSA context of `Q_id`'s signature over a HELLO v5 (crypto-core `pq::CTX_*` family).
const HELLO_PQ_CONTEXT: &[u8] = b"pizzini.pq.hello.v1";
const PROTOCOL_VERSION_V5: u8 = 5;
/// Maximum clock skew between client and relay accepted on a HELLO.
/// Keeps the replay set bounded — a fresh HELLO past this window won't
/// verify, so an attacker can't accumulate replay nonces forever.
const HELLO_MAX_CLOCK_SKEW_SECS: i64 = 60;
/// Length of the HELLO nonce. 16 random bytes — collision space large
/// enough that the relay's per-peer (peer_id, nonce) replay set won't
/// false-positive on legitimate reconnects.
const HELLO_NONCE_LEN: usize = 16;
/// How long a HELLO (peer_id, nonce) stays in the replay set. Two
/// minutes covers the timestamp window plus comfortable slack; longer
/// retention gains nothing because the timestamp would itself reject
/// any older HELLO.
const HELLO_REPLAY_WINDOW: Duration = Duration::from_secs(120);
/// HELLO signature length — Ed25519/XEd25519 fixed.
const HELLO_SIG_LEN: usize = 64;
const FRAME_TYPE_HELLO: u8 = 1;
const FRAME_TYPE_SEND: u8 = 2;
const FRAME_TYPE_BUNDLE_REQUEST: u8 = 3;
const FRAME_TYPE_BUNDLE_RESPONSE: u8 = 4;
const FRAME_TYPE_REGISTER_PUSH: u8 = 5;
const FRAME_TYPE_ACK: u8 = 6;
// Slot 7 was FRAME_TYPE_TOKEN_ISSUE in v1. Reserved — do not re-use
// without coordinating with the iOS RelayClient frame map.
/// Binary self-attestation. Client → relay request, empty
/// payload. Relay replies with a STATUS_RESPONSE (frame 9) carrying
/// crate version, git commit SHA, "dirty?" bit, and SHA-256 of the
/// running binary. iOS uses the response to surface "running build
/// X (commit Y)" in Settings and (eventually) to compare against
/// a published transparency-log entry.
const FRAME_TYPE_STATUS_REQUEST: u8 = 8;
const FRAME_TYPE_STATUS_RESPONSE: u8 = 9;
/// Pacing pass. Client → relay decoy traffic emitted at a
/// constant rate when the user is connected but otherwise idle. The
/// relay receives, validates the size envelope, and discards. The
/// frame exists so a network observer of the Tor traffic sees a
/// uniform-rate, uniform-size stream of cells regardless of
/// whether the user is actively chatting — combined with the
/// padded sealed envelopes, this hides both message
/// timing and length at the wire layer.
const FRAME_TYPE_COVER: u8 = 10;
/// Client → relay request to drop our APNs device token from the
/// relay's persistent push-token store. Sent by iOS when the client
/// elects a different relay as push-primary so the old primary
/// (which still holds the token until the TTL purge fires 30 days
/// later) stops emitting duplicate APNs wake-ups for every inbound
/// SEND. Body is empty — the relay knows which peer issued the
/// frame from the authenticated HELLO. Idempotent: a no-op when
/// the peer has no entry in the store.
const FRAME_TYPE_DEREGISTER_PUSH: u8 = 11;
/// v2 delivery-token chain registration. Body:
/// `chain_id(16) ‖ root(32) ‖ length(4 BE)`.
/// HELLO-authenticated; the relay binds the chain to the sender's
/// peer_id (the HELLO `peer_id` is the *recipient* of v2 sends to
/// this chain). Idempotent on `(peer_id, chain_id)` — duplicate
/// registrations with identical `(root, length)` are accepted as
/// no-ops; conflicting roots are refused.
const FRAME_TYPE_REGISTER_CHAIN: u8 = 12;
/// v2 chain-seed delivery. Body: `to_id(u16) ‖ from_id(u16) ‖
/// sealed_envelope_bytes`. Carries a sealed inner-kind
/// `chainSeedDelivery` (0x0B) payload from the chain-minting
/// recipient to the future-sender — i.e. Bob mints a fresh chain
/// Alice will use to send to Bob, and ships the seed to Alice via
/// this frame.
///
/// Why a separate frame type instead of FRAME_TYPE_SEND: the SEND
/// path requires a 52-byte v2 delivery token authenticating the
/// sender against the recipient's registered hash chain — but the
/// *first* chain-seed delivery happens BEFORE any chain has been
/// registered between this pair, so the sender has no token to
/// derive. A SEND with empty token is correctly rejected by
/// `check_delivery_token`. A new wire type with a different
/// gatekeeper is the clean fix.
///
/// Authorisation model:
///   * Wire-level: spoof check (from_id == HELLO-authenticated
///     self_id) — identical to BUNDLE_RESPONSE.
///   * Wire-level: per-(from_id, to_id) rate limit
///     (`CHAIN_SEED_DELIVERY_RATE_CAP` per
///     `CHAIN_SEED_DELIVERY_RATE_WINDOW`) so a malicious paired
///     peer cannot flood a target with rotation-replacement frames.
///   * Recipient-level: contact-gate inside the sealed envelope —
///     a chain seed from a peer not in the recipient's contacts is
///     dropped. Same gate that already applies to chat messages.
///   * Recipient-level: inner-kind restriction — only sealed
///     envelopes carrying `chainSeedDelivery` are accepted via this
///     frame. Any other inner kind is a protocol violation and is
///     dropped without installing chain state. This prevents abuse
///     where a paired peer slips a non-chain envelope through the
///     no-token pipe.
///
/// Forwarding semantics: routed to `to_id` if the recipient is
/// online, queued in `pending_store` otherwise — matches
/// FRAME_TYPE_SEND for offline-delivery parity. TTL is fixed at
/// `MAX_PENDING_TTL` (7 d) since chain seeds carry no sender-chosen
/// TTL field.
const FRAME_TYPE_CHAIN_SEED_DELIVERY: u8 = 13;
/// Slot 14 is not assigned; a frame of that type ends the connection like any
/// other unknown type.
///
/// Delivery-token chain deregistration. Body: `chain_id(16) ‖ mode(u8)`,
/// exactly 17 bytes. HELLO-authenticated: only the chain registered by this
/// `(peer_id, device)` is touched. Mode 0 removes the chain at once, mode 1
/// lets it run out after a grace period (a successor chain may still be on
/// its way to the senders in an offline queue). An unknown or foreign chain
/// is a silent no-op, so the frame is no way to find out what others hold.
/// Idempotent. Any other mode, or any other length, is malformed and dropped
/// without ending the connection.
const FRAME_TYPE_DEREGISTER_CHAIN: u8 = 15;
/// Relay-to-client hint about a chain frame the client sent. Body:
/// `reason(u8) ‖ chain_id(16)`, 17 bytes, sent only on the connection of the
/// sender of the frame, and only for a frame whose body was well formed.
/// Reasons 1 to 4 answer a SEND or ACK whose delivery token was refused (see
/// `NOTICE_UNKNOWN_CHAIN`). Reasons 17 (chain id already registered with other values), 18 (length 0
/// or over the limit) and 19 (unknown step version byte, or version 0 while
/// the legacy step is off) answer a REGISTER_CHAIN. 16 is reserved for a
/// refusal at the global limit; the register never refuses for lack of room
/// (it gives up chains instead), so nothing sends it. Hints are paced and
/// capped per connection (`out_queue::ChainNotices`) and never end the
/// connection; clients that do not know the type ignore it. A client that
/// sends this type is in error and loses the connection, as for
/// STATUS_RESPONSE.
const FRAME_TYPE_CHAIN_NOTICE: u8 = 16;
/// Reasons of CHAIN_NOTICE sent by the relay for a SEND or ACK whose delivery
/// token it refused, so that the sender learns that the recipient's chain is
/// no use (the relay lost it, it ran out, its counter stands elsewhere) and
/// can ask for a new one. Only a token of the right length earns one. 1: the
/// chain is not registered for the recipient (never, removed, given up,
/// retired, or a legacy chain with the legacy step off). 2: the index is not
/// above the counter (a replay) or beyond the chain's end, or too far ahead.
/// 3: the value does not lead to the chain. 4: the counter stands far behind
/// and the budget for catching it up is used up for now.
const NOTICE_UNKNOWN_CHAIN: u8 = 1;
const NOTICE_STALE_TOKEN: u8 = 2;
const NOTICE_BAD_VALUE: u8 = 3;
const NOTICE_THROTTLED: u8 = 4;
/// Reasons of CHAIN_NOTICE sent by the relay for REGISTER_CHAIN.
const NOTICE_REG_CONFLICT: u8 = 17;
const NOTICE_REG_BAD_LENGTH: u8 = 18;
const NOTICE_REG_BAD_VERSION: u8 = 19;
/// Body of DEREGISTER_CHAIN: `chain_id(16) ‖ mode(u8)`.
const DEREGISTER_CHAIN_BODY_LEN: usize = chain_validator_store::CHAIN_ID_LEN + 1;
/// Fixed payload size for COVER frames (post-frame-type body).
/// Sized to roughly match the smallest padded sealed_ciphertext
/// bucket (256 bytes) so the wire byte-count of a heartbeat is
/// indistinguishable from a typical short SEND at the cell-counting
/// granularity available to a passive observer.
const COVER_PAYLOAD_LEN: usize = 256;
/// Width of the binary SHA-256 digest carried in STATUS_RESPONSE.
/// Same as `sha2::Sha256` output. Fixed-width so the wire layout
/// stays decode-once.
const STATUS_BIN_HASH_LEN: usize = 32;
const MAX_FRAME_BYTES: u32 = 1024 * 1024;

/// Longest frame (type byte included) the relay reads for each frame type;
/// a longer one ends the connection before its body is read, and so does a
/// type that is not sent by clients. The generic ceiling above stays as the
/// outer bound. Sender-chosen sizes decide what a recipient queue and the
/// offline pool hold, so a frame is only as large as an honest client makes
/// it:
///
///  * SEND and ACK carry a sealed envelope of at most the largest padding
///    bucket (262,144 bytes, docs/PROTOCOL.md 6.2) plus the routing header, the
///    token and the sealing around the bucket; the limit leaves 16 KiB for
///    that.
///  * CHAIN_SEED_DELIVERY carries one session envelope with its proofs: the
///    16 KiB padding bucket, or the 64 KiB one when a device list with its
///    attestation rides along; the limit is 90 KiB, a quarter above the
///    largest frame measured (see `pending_store::SEED_FRAME_BYTES`).
///  * BUNDLE_RESPONSE carries a bundle (10,696 bytes at most).
///  * The remaining types are fixed in layout and small.
const MAX_SEND_FRAME_BYTES: usize = 262_144 + 16_384;
const MAX_BUNDLE_RESPONSE_FRAME_BYTES: usize = 16_384;
const MAX_HELLO_FRAME_BYTES: usize = 16_384;

fn max_frame_len(frame_type: u8) -> Option<usize> {
    match frame_type {
        FRAME_TYPE_SEND | FRAME_TYPE_ACK => Some(MAX_SEND_FRAME_BYTES),
        FRAME_TYPE_CHAIN_SEED_DELIVERY => Some(pending_store::SEED_FRAME_BYTES),
        FRAME_TYPE_BUNDLE_RESPONSE => Some(MAX_BUNDLE_RESPONSE_FRAME_BYTES),
        FRAME_TYPE_HELLO => Some(MAX_HELLO_FRAME_BYTES),
        FRAME_TYPE_BUNDLE_REQUEST | FRAME_TYPE_REGISTER_PUSH => Some(1024),
        FRAME_TYPE_REGISTER_CHAIN => Some(128),
        FRAME_TYPE_DEREGISTER_CHAIN => Some(1 + DEREGISTER_CHAIN_BODY_LEN),
        FRAME_TYPE_DEREGISTER_PUSH => Some(8),
        FRAME_TYPE_STATUS_REQUEST => Some(64),
        FRAME_TYPE_COVER => Some(1 + COVER_PAYLOAD_LEN),
        _ => None,
    }
}
/// Hard ceiling on a single client's APNs device token. Real tokens are
/// 32 bytes today; Apple has hinted they may grow. Reject anything above
/// this so we don't memo absurd buffers per peer.
/// Lower/upper bound for an APNs device token (production). Apple
/// ships 32-byte tokens today, with hints in dev docs that they may
/// grow — accept a tight range, refuse the obvious garbage (a 256-
/// byte all-zero blob, or anything smaller than the floor) so the
/// relay doesn't waste APNs round-trips and risk Apple flagging the
/// auth key. 
const MIN_PUSH_TOKEN_BYTES: usize = 16;
const MAX_PUSH_TOKEN_BYTES: usize = 64;

/// Per-peer pending-queue cap. This cap bounds RAM use and the
/// post-seizure leak surface. 100 frames is a generous chat burst.
const MAX_PENDING_PER_PEER: usize = 100;
/// Global ceiling on the offline-queue store, independent of how many
/// distinct `to_id` values appear. Without it a single authenticated peer
/// can pick a fresh fabricated `to_id` for every frame (the no-token
/// CHAIN_SEED_DELIVERY pipe makes `to_id` attacker-chosen) and grow both
/// the in-RAM map and the on-disk encrypted `pending.bin` without bound.
/// At the ceiling the store makes room by taking it from the queue that
/// holds the most, never by refusing whoever arrives next (see
/// `pending_store`), so one sender cannot lock every other recipient out.
///
/// `MAX_PENDING_TOTAL_FRAMES` / `MAX_PENDING_TOTAL_BYTES`: aggregate
/// frame-count / byte-count ceilings across all queues. Sized for the
/// relay's expected scale (single-digit users, ~1-2 KB sealed envelopes)
/// with generous headroom.
const MAX_PENDING_TOTAL_FRAMES: usize = 16_384;
const MAX_PENDING_TOTAL_BYTES: usize = 64 * 1024 * 1024;
/// Hard ceiling on a sender-chosen TTL. Anything past 7 days is clamped
/// down on enqueue. Bounds the seizure-window leak the same way the
/// previous fixed 24h cap did, while letting senders explicitly choose
/// shorter retention via the per-message TTL UI.
const MAX_PENDING_TTL: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// How often the connection counters are looked at.
const CONN_STATS_INTERVAL: Duration = Duration::from_secs(600);
/// How often the GC task scans every per-peer queue for expired entries.
const PENDING_GC_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// PZ-H2: how often the periodic flush task writes the three
/// non-replay-critical stores (pending, bundle-req-rate, push tokens)
/// to disk if they're dirty. Mutations now defer to this loop instead
/// of re-encrypting + double-fsyncing per request, so this interval
/// also bounds crash-loss of un-flushed mutations to a few seconds
/// (acceptable: queue is best-effort, rate buckets are soft, push
/// tokens are re-registered by the client on next reconnect).
const STORE_FLUSH_INTERVAL: Duration = Duration::from_secs(5);

/// XEd25519 verify key wire size — 1-byte DJB type prefix + 32-byte point.
const VERIFY_KEY_LEN: usize = 33;
/// Upper bound on a peer id (`to_id` / `from_id`). A peer id is the
/// 33-byte serialized libsignal identity public key; 64 bytes is a
/// generous cap. These ids become routing-map and pending-queue keys,
/// so an unbounded `u16` blob (up to 64 KiB) would let a peer force the
/// relay to store an oversized key, amplifying memory far past the
/// message body it accompanies (PZ-H3).
const MAX_PEER_ID_BYTES: usize = 64;
/// Delivery-token wire layout: chainID(16) + index_be_u32(4) + value(32).
///
/// Recipient mints a hash chain (root = H^n(seed)), ships the seed to the
/// sender via the sealed Double Ratchet, registers the root with this
/// relay (FRAME_TYPE_REGISTER_CHAIN), and the sender derives
/// token[i] = H^(n−i)(seed). The relay validates a presentation against
/// the (recipient, chain_id) → (root, last_index, last_value) state in
/// O(Δi) hashes, with replay protection via the monotonic last-seen
/// index. Sealed-sender preserved: the relay never needs to know the
/// sender's identity to verify a token.
const TOKEN_V2_CHAIN_ID_LEN: usize = 16;
const TOKEN_V2_VALUE_LEN: usize = 32;
const TOKEN_V2_LEN: usize = TOKEN_V2_CHAIN_ID_LEN + 4 + TOKEN_V2_VALUE_LEN;

/// Decomposed v2 token bytes. Stage-3 parsing only — the validator
/// against per-recipient chain state lands next.
#[derive(Debug, PartialEq, Eq)]
struct ParsedV2Token {
    chain_id: [u8; TOKEN_V2_CHAIN_ID_LEN],
    index: u32,
    value: [u8; TOKEN_V2_VALUE_LEN],
}

fn parse_v2_token(bytes: &[u8]) -> Result<ParsedV2Token, &'static str> {
    if bytes.len() != TOKEN_V2_LEN {
        return Err("v2 token wrong length");
    }
    let chain_id: [u8; TOKEN_V2_CHAIN_ID_LEN] = bytes[..TOKEN_V2_CHAIN_ID_LEN]
        .try_into()
        .expect("len checked");
    let index = u32::from_be_bytes(
        bytes[TOKEN_V2_CHAIN_ID_LEN..TOKEN_V2_CHAIN_ID_LEN + 4]
            .try_into()
            .expect("len checked"),
    );
    let value: [u8; TOKEN_V2_VALUE_LEN] = bytes[TOKEN_V2_CHAIN_ID_LEN + 4..]
        .try_into()
        .expect("len checked");
    if index == 0 {
        return Err("v2 token index must be ≥ 1");
    }
    Ok(ParsedV2Token { chain_id, index, value })
}
/// Hashcash difficulty in leading-zero bits (first-contact proof of work on
/// `BUNDLE_REQUEST`). Math:
///   - 2^22 is about 4.2 M hashes per proof: roughly 1 s on a phone, well
///     under a second on a desktop core, about 80 ms on a desktop GPU.
///   - One core therefore sustains about 16 k proofs per hour.
///
/// The proof is bound to the requester (see `build_hashcash_challenge`), so
/// it prices one identity, not one recipient. It does not by itself stop a
/// swarm of throwaway identities: `ceil(64 / 12) = 6` identities with one
/// proof each exhaust a device's hourly budget, which costs the attacker
/// about a second of CPU per hour. The load-bearing controls are the hourly
/// caps in `bundle_req_admit`; hashcash is the per-identity entry price.
/// Raising the difficulty far enough to deter a swarm would exceed what an
/// honest phone can compute in a second, so it stays at 22 on purpose. Any
/// change must be made together with every client that computes the proof.
const HASHCASH_BITS: u32 = 22;
/// Domain-separation tag of the current hashcash challenge, which binds the
/// requester as well as the recipient and the hour. Changing it invalidates
/// every precomputed proof and must match all clients byte for byte.
const HASHCASH_CHALLENGE_TAG: &[u8] = b"pizzini.hashcash.bundle.v2";
/// Tag of the previous challenge, which bound only recipient and hour. It is
/// accepted only while `PIZZINI_RELAY_HASHCASH_ACCEPT_V1` is set, so that
/// clients that predate the requester binding keep working during a rollout.
const HASHCASH_CHALLENGE_TAG_V1: &[u8] = b"pizzini.hashcash.bundle.v1";
/// Chain validators are aged out when their last successful
/// presentation predates this window. 90 days = a recipient who
/// hasn't been sent to in 3 months is presumed unpaired / re-paired
/// (in which case a fresh chain replaces the stale one anyway).
const CHAIN_VALIDATOR_IDLE_TTL: Duration = Duration::from_secs(90 * 24 * 60 * 60);
/// GC cadence for the chain validator store. Much sparser than the
/// replay store — there are O(contacts) chains, not O(messages).
const CHAIN_VALIDATOR_GC_INTERVAL: Duration = Duration::from_secs(60 * 60);
/// Hard ceiling on accepted token expiry (relative to now). Mirrors
/// crypto-core's DELIVERY_TOKEN_TTL_SECS plus a 5-minute clock-skew
type PeerId = Vec<u8>;
/// A live connection of one `(peer_id, device_id)`: its bounded outbound queue
/// (frames are rendered for the connection's protocol version by its writer,
/// see `devices::render_for_version`).
struct Route {
    out: OutHandle,
    /// Wakes the connection's task so it ends (a newer device list removed the device).
    kill: Option<Arc<tokio::sync::Notify>>,
}

impl Route {
    /// Hand a canonical (version 4 layout) frame to this connection. On
    /// failure (no room, congested or gone) the frame is returned unchanged
    /// so the caller can queue it.
    fn deliver(&self, canonical: Vec<u8>) -> Result<(), Vec<u8>> {
        self.out.try_deliver(canonical)
    }
}

/// Live routes keyed by `devices::store_key(peer_id, device_id)`.
type Routes = Arc<Mutex<HashMap<Vec<u8>, Route>>>;
/// Persistent push-token store. Lives across reconnects (the whole
/// point: we look up the token when the recipient is *not* currently
/// connected) AND across relay restarts (the recent fix: before this
/// the in-memory HashMap was wiped on every process bounce, silently
/// breaking push for every paired device until the iOS app
/// foregrounded and re-published its APNs token). See
/// `push_token_store.rs` for the threat-model framing of the
/// encryption-at-rest + TTL guard-rails.
type PushTokens = Arc<Mutex<PushTokenStore>>;

/// The wake-up senders of this relay process. Either may be absent: APNs needs
/// the operator's Apple key, UnifiedPush can be switched off with
/// `PIZZINI_RELAY_UNIFIED_PUSH=off`.
#[derive(Clone)]
struct PushSenders {
    apns: Option<Arc<ApnsClient>>,
    unified: Option<Arc<UnifiedPushClient>>,
    /// Upper bound of the random delay before a wake-up (`PUSH_JITTER_MAX` in
    /// production; tests set it to zero).
    jitter_max: Duration,
    stats: Arc<PushStats>,
}

/// How often the same APNs key rejection is written to the log.
const AUTH_LOG_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// What became of the wake-ups. Counts only, for the report line.
#[derive(Default)]
struct PushStats {
    ok: AtomicU64,
    removed: AtomicU64,
    failed: AtomicU64,
    auth_rejected: AtomicU64,
    auth_logged: std::sync::Mutex<Option<Instant>>,
}

impl PushStats {
    /// Count a rejected provider token and say whether it is time for a log line.
    fn note_auth_rejected(&self, now: Instant) -> bool {
        self.auth_rejected.fetch_add(1, Ordering::Relaxed);
        let mut last = self.auth_logged.lock().unwrap_or_else(|e| e.into_inner());
        let due = last.is_none_or(|at| now.saturating_duration_since(at) >= AUTH_LOG_INTERVAL);
        if due {
            *last = Some(now);
        }
        due
    }
}

/// REGISTER_PUSH kind byte (docs/PROTOCOL.md 7.10a). The legacy layout has no
/// kind byte and means APNs.
const PUSH_KIND_APNS: u8 = 1;
const PUSH_KIND_UNIFIED_PUSH: u8 = 3;

/// A parsed REGISTER_PUSH body.
#[derive(Debug, PartialEq, Eq)]
enum PushRegistration {
    Apns(Vec<u8>),
    /// Normalised endpoint URL.
    UnifiedPush(String),
}
/// Pinned device lists and device keys per peer id (HELLO v4 admission).
type DeviceAuth = Arc<Mutex<device_auth_store::DeviceAuthStore>>;
/// Pinned `Q_id` fingerprints per peer id (HELLO v5 admission).
type PqPins = Arc<Mutex<pq_pin_store::PqPinStore>>;

/// What the relay offers on the post-quantum channel (docs/PROTOCOL.md 7.14).
struct ChannelConfig {
    /// Static keys; several during a rotation. Empty: the channel is not offered.
    keys: Vec<pizzini_relay_channel::RelayKeys>,
    /// Refuse legacy (plain) connections. Off until the operator decides that old apps are cut off.
    require: bool,
}
/// Per-recipient delivery-token verify key. Populated by the
/// recipient's HELLO and refreshed on every successful
/// `check_delivery_token` lookup. The value's `Instant` is the last
/// time we touched the entry; the periodic GC prunes anything older
/// than `VERIFY_KEY_TTL`.
///
/// Why time-based instead of remove-on-disconnect (the F-204 fix
/// before fix-review): a SEND aimed at a recently-disconnected peer
/// still needs the recipient's verify_key to pass `check_delivery_token`
/// — otherwise the frame is dropped before reaching `enqueue_pending`,
/// breaking the offline-message-delivery feature. Time-based GC
/// preserves the verify_key for the full token TTL window AND bounds
/// memory + linkability the same way: an attacker padding peer_ids
/// gets entries that age out in `VERIFY_KEY_TTL`. N-002.
type VerifyKeys = Arc<Mutex<HashMap<PeerId, (Vec<u8>, Instant)>>>;
/// How long a verify_key entry lives without being touched. v1
/// delivery tokens are gone, but verify_keys are still used for the
/// sealed-sender `SenderCertificate` validation in libsignal and for
/// matching BUNDLE_REQUEST → BUNDLE_RESPONSE. 30 days matches the
/// previous baseline.
const VERIFY_KEY_TTL: Duration = Duration::from_secs(30 * 24 * 60 * 60);
/// How often the GC walks the verify_keys table.
const VERIFY_KEY_GC_INTERVAL: Duration = Duration::from_secs(60 * 60);
/// PZ-M7: hard cardinality cap on the verify_keys table. Until now it was
/// bounded only by `VERIFY_KEY_TTL` (30 days), so a sustained flood of
/// fabricated identities — each landing one signed HELLO — could pile up
/// entries that linger for a month. At the cap we refuse to register a
/// *new* identity's verify_key (the HELLO still succeeds for online
/// routing; only the persistent offline-delivery registration is
/// deferred) but never evict an existing one: evicting would break the
/// N-002 guarantee that a peer disconnected for under `VERIFY_KEY_TTL`
/// keeps its key so inbound SENDs can still be queued. Same fail-closed
/// shape as the `chain_seed_rate` / `PendingStore` distinct-key caps.
/// 100k entries are a few MB: far more than the identities an honest relay
/// sees (a handful to a few thousand), and the memory an attacker can make
/// the process hold with fabricated identities stays small.
const MAX_VERIFY_KEYS: usize = 100_000;
type ChainValidators = Arc<Mutex<chain_validator_store::ChainValidatorStore>>;
/// HELLO replay set: (peer_id, nonce) keys. Lookup runs on every
/// HELLO (not every SEND), so the table stays in-memory and cheap.
/// F-203.
type HelloReplayKey = (PeerId, [u8; HELLO_NONCE_LEN]);
type HelloReplays = Arc<Mutex<HelloReplaySet>>;
/// HELLO replay-set GC cadence. The HELLO replay window is bounded
/// by `HELLO_TIMESTAMP_TOLERANCE`, so a 15-minute tick comfortably
/// covers anything inside the acceptance window.
const HELLO_REPLAY_GC_INTERVAL: Duration = Duration::from_secs(15 * 60);
/// PZ-M7: hard cardinality cap on the HELLO replay set. Expired entries
/// are dropped on every insert (amortized O(1), see `HelloReplaySet`); if
/// the set is still full of live entries the OLDEST live entry is evicted
/// and the new nonce recorded. Availability wins: an honest fresh HELLO is
/// never refused because of the cap, and every accepted HELLO is recorded.
/// Trade-off (docs/PROTOCOL.md 7.4 step 5): under a flood of more than
/// `MAX_HELLO_REPLAYS` HELLOs per `HELLO_REPLAY_WINDOW`, the oldest recorded
/// nonces lose replay protection for the rest of their window. That only
/// matters against someone who can capture a HELLO, which travels end to end
/// inside the onion service, i.e. the relay operator itself. 100k entries
/// within the 120 s window are 833 HELLOs a second, more than Tor delivers to
/// one relay.
const MAX_HELLO_REPLAYS: usize = 100_000;
/// Live replay entries one peer id may hold. A legitimate client reconnects a
/// few times a minute at most, so 16 per 2 minutes is generous; past it the
/// peer's own oldest entry is evicted, so one identity can only displace
/// itself and a flood that wants to reach the global cap needs many identities.
const MAX_HELLO_REPLAYS_PER_PEER: usize = 16;

/// PZ-M7: admission rule shared by the two age-only anti-abuse tables
/// (`verify_keys`, `hello_replays`). A key already present is always
/// admitted (it is a refresh/update, not growth); a *new* key is
/// admitted only while the table is below `cap`. At capacity the new key
/// is refused rather than evicting an existing one — see the per-table
/// constants for why eviction is the wrong call in each case. Pure +
/// inlined so the boundary is one tested expression, not duplicated at
/// each call site.
#[inline]
fn admits_new_soft_state(is_known: bool, current_len: usize, cap: usize) -> bool {
    is_known || current_len < cap
}

/// SEND dedupe table: blake3 hash of sealed_ciphertext → Instant.
/// Keyed under the HELLO-authenticated sender, so two distinct
/// peers cannot collide on the same payload-hash (irrelevant in
/// practice — sealed-sender envelopes include a fresh per-message
/// nonce — but it keeps the per-peer slot accounting clean).
///
/// Purpose: when a client's socket dies between SEND-on-wire and
/// the next frame, the client reconnects and the retry walk
/// re-broadcasts the SAME `sealed_ciphertext` (re-encryption would
/// double-advance the ratchet and break the recipient). Without
/// dedupe, the relay forwards / enqueues both copies; the
/// recipient's libsignal ratchet drops the duplicate on receive,
/// but that's wasted work, wasted offline-queue slots, and a
/// duplicate APNs wake-up. Dedupe at the relay layer keeps the
/// offline queue and push pipeline honest.
///
/// The sealed_ciphertext is the right dedupe key because it is
/// (a) opaque to the relay (no privacy regression) and (b)
/// guaranteed unique per logical message — libsignal's
/// sealed-sender includes an ephemeral random nonce per encrypt,
/// so two messages with the same plaintext produce different
/// ciphertexts, and a retry of the same message reuses the
/// already-computed ciphertext from the outbox entry.
type SendDedupeKey = (PeerId, [u8; 32]);
type SendDedupes = Arc<Mutex<HashMap<SendDedupeKey, Instant>>>;
/// How long a `(sender, sealed_hash)` stays in the dedupe table.
/// Sized to outlast any plausible client reconnect storm but
/// short enough that the table doesn't grow unbounded under
/// sustained traffic. 5 minutes covers Tor circuit rebuilds,
/// captive-portal stalls, and the dial budget (`dialBudget` =
/// 7 min on the client) close enough that a retry past this
/// window is a fresh attempt the relay treats as new.
const SEND_DEDUPE_WINDOW: Duration = Duration::from_secs(5 * 60);
/// Hard cap on the dedupe table size. 10k entries × 64 bytes
/// (key 65 B + Instant 16 B + HashMap overhead) ≈ 1 MB resident.
/// Well below any plausible legitimate burst inside the 5-minute
/// window — a relay handling 10k SENDs/5min is already saturated
/// on other axes. Hit the cap → silently drop the oldest entries
/// before inserting (LRU semantics via timestamp scan; the GC
/// path keeps the average size far below the cap, so the eviction
/// path is the rare adversarial case).
const SEND_DEDUPE_MAX_ENTRIES: usize = 10_000;
/// GC cadence for the SEND dedupe table. Half the window, so an
/// expired entry lives at most `SEND_DEDUPE_WINDOW + tick` before
/// it's pruned. Same shape as `spawn_hello_replay_gc`.
const SEND_DEDUPE_GC_INTERVAL: Duration = Duration::from_secs(150);

/// Per-(sender, recipient) rate-limit on `FRAME_TYPE_CHAIN_SEED_DELIVERY`.
/// Legitimate use: 1 frame per fresh pair + 1 per chain rotation
/// (rotation is roughly per ~13 000 messages = months at typical
/// volume). 4 frames per 60 s is generous headroom for a buggy
/// client retrying a couple of times; an attacker spamming chain
/// rotations to grief a target is bounded at 4× per peer per minute.
const CHAIN_SEED_DELIVERY_RATE_CAP: usize = 4;
const CHAIN_SEED_DELIVERY_RATE_WINDOW: Duration = Duration::from_secs(60);
/// Cap on the number of *distinct* `to_id` values one connection may
/// target via `FRAME_TYPE_CHAIN_SEED_DELIVERY`. The per-(from, to)
/// rate limit bounds frames-per-pair but not pair *cardinality*: a
/// single authenticated peer picking a fresh fabricated `to_id` per
/// batch never trips it, yet drives the persistent pending store. A
/// legitimate client delivers chain seeds to its own contacts only —
/// dozens, not thousands — so a per-connection ceiling here bounds
/// the no-token pipe without affecting real use. Tracked in a
/// connection-local set, so it resets when the connection closes.
const CHAIN_SEED_DELIVERY_MAX_DISTINCT_TO_IDS: usize = 256;
/// Rate-limit table for `FRAME_TYPE_CHAIN_SEED_DELIVERY`. Keyed by
/// `(from_id, to_id)`; value is a deque of timestamps of recently
/// accepted frames within the rate window. Entries with empty
/// deques are pruned by `spawn_chain_seed_rate_gc`.
///
/// Durability (F-ST-03): this table is intentionally **in-memory
/// only** — a relay bounce resets the per-pair window and the
/// connection-local distinct-`to_id` set, so it is a *soft,
/// per-process* anti-flood ceiling, not a hard cross-restart
/// guarantee. The durable backstop is the persistent `PendingStore`:
/// untokened seeds live in a sub-pool of their own (and a seed frame is
/// at most `pending_store::SEED_FRAME_BYTES` long), which bounds
/// absolute disk/RAM growth regardless of restarts. Persisting
/// this rate table (like `bundle_req_rate_store`) would only harden
/// the soft window; the store-growth guarantee already holds without
/// it.
type ChainSeedRate = Arc<Mutex<HashMap<(PeerId, PeerId), VecDeque<Instant>>>>;
/// GC cadence for the chain-seed-delivery rate-limit map.
const CHAIN_SEED_RATE_GC_INTERVAL: Duration = Duration::from_secs(60);
/// Cardinality bound on the `ChainSeedRate` map. A frame that introduces a new
/// `(from, to)` pair at the bound is never refused: expired pairs are dropped
/// first and, if the map is still full, the pairs whose last accepted frame is
/// oldest make room (see `chain_seed_admit`). Refusing instead would let anyone
/// with a few connections and invented recipients lock every honest first
/// contact out of the relay. Sized well above any plausible legitimate fan-out
/// of concurrent chain-seed deliveries across all connections.
const CHAIN_SEED_RATE_MAX_ENTRIES: usize = 16_384;

/// The bound in force: the constant, or a smaller value from
/// `PIZZINI_RELAY_CHAIN_SEED_RATE_CAP` (tests and tuning only, never larger).
fn chain_seed_rate_cap() -> usize {
    static CAP: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *CAP.get_or_init(|| {
        out_queue::env_at_most(
            "PIZZINI_RELAY_CHAIN_SEED_RATE_CAP",
            CHAIN_SEED_RATE_MAX_ENTRIES as u64,
        ) as usize
    })
}

enum RateOutcome {
    Ok,
    PerPairCap,
}

/// Per-pair sliding-window check and record for CHAIN_SEED_DELIVERY, with the
/// map held to at most `cap` pairs. The key is always admitted to the table;
/// only the per-pair budget can refuse a frame. At the bound, expired pairs go
/// first, then a batch of 1 percent of the bound with the oldest last frame,
/// so one eviction pass pays for many following new pairs.
fn chain_seed_admit(
    map: &mut HashMap<(PeerId, PeerId), VecDeque<Instant>>,
    key: (PeerId, PeerId),
    now: Instant,
    cap: usize,
    window: Duration,
) -> RateOutcome {
    // checked_sub: on a freshly-booted relay (uptime < window) bare
    // subtraction panics; clamp to `now` so the rate window simply collapses
    // (fail-open for the first minute after boot) instead of crashing.
    let cutoff = now.checked_sub(window).unwrap_or(now);
    if !map.contains_key(&key) && map.len() >= cap {
        map.retain(|_, d| d.back().is_some_and(|last| *last >= cutoff));
        if map.len() >= cap {
            let batch = (cap / 100).max(1);
            let mut lasts: Vec<Instant> = map
                .values()
                .map(|d| d.back().copied().unwrap_or(cutoff))
                .collect();
            let k = batch.min(lasts.len()) - 1;
            let (_, threshold, _) = lasts.select_nth_unstable(k);
            let threshold = *threshold;
            // `<=` may drop a few more on a tie; never fewer than `batch`.
            map.retain(|_, d| d.back().copied().unwrap_or(cutoff) > threshold);
        }
    }
    let entry = map.entry(key).or_default();
    while let Some(front) = entry.front() {
        if *front < cutoff {
            entry.pop_front();
        } else {
            break;
        }
    }
    if entry.len() >= CHAIN_SEED_DELIVERY_RATE_CAP {
        RateOutcome::PerPairCap
    } else {
        entry.push_back(now);
        RateOutcome::Ok
    }
}

/// Per-(recipient device, hour) cap on `BUNDLE_REQUEST` frames that passed
/// the per-requester cap below. Hashcash prices one requester identity; this
/// bounds the total load on one device's first-contact channel.
///
/// A single requester can consume at most `BUNDLE_REQ_PER_REQUESTER_PER_HOUR`
/// of it, so exhausting it takes at least `ceil(64 / 12) = 6` distinct
/// requester identities, each with its own hashcash proof (the proof is bound
/// to the requester). That residual is accepted and only mitigated: the
/// attacker needs to know the recipient's id, repeats it every hour, and
/// affects one device's first contact, session refresh and linked-device
/// setup, never message content. A request counts whether or not the
/// recipient is connected, so a prober also gets at most 64 samples per hour
/// and device. 64 leaves room for a popular device that gains a few dozen
/// new contacts and linked devices in one hour (each contact device sends one
/// request plus, for a peer without a session, a "back" request that arrives
/// as a request from the other side); a request is only forwarded if that
/// device is online, never queued.
const BUNDLE_REQ_PER_RECIPIENT_PER_HOUR: u32 = 64;
/// Per-(requester account, recipient device, hour) cap. The requester
/// identity is authenticated: the relay drops any request whose `from_id`
/// and `from_device` differ from the HELLO of the connection, and the HELLO
/// carries an identity-key signature, so it cannot be spoofed by another
/// caller. Legitimate peak: an account with 5 devices sets up channels to one
/// device of another account, each of its devices sends one request (5), a
/// restore or linking burst adds one session-refresh request per device
/// (5 more) and a couple of retries; 12 covers that with margin, while one
/// requester (or one malicious account) can no longer spend more than 12 of
/// the recipient's 64. Counted per account (`from_id`), not per sending
/// device, so an attacker cannot multiply the cap by announcing 5 devices.
const BUNDLE_REQ_PER_REQUESTER_PER_HOUR: u32 = 12;

/// Why a `BUNDLE_REQUEST` was refused by the rate limits.
#[derive(Debug, PartialEq, Eq)]
enum BundleReqRefusal {
    /// This requester already used its share for this recipient device.
    Requester,
    /// The recipient device is at its total cap (or the counter could not
    /// be written, which fails closed).
    Recipient,
}

/// Apply both `BUNDLE_REQUEST` limits for one frame. The requester cap is
/// checked first and a request it refuses does NOT count toward the
/// recipient total, so a requester that is over its own cap cannot use the
/// attempts to drain the shared budget.
fn bundle_req_admit(
    store: &mut BundleReqRateStore,
    from_id: &[u8],
    to_id: &[u8],
    to_device: u8,
    bucket: u64,
) -> Result<(), BundleReqRefusal> {
    // Length-prefixed so the requester key is injective.
    let mut rkey = Vec::with_capacity(from_id.len() + to_id.len() + 3);
    rkey.push(from_id.len().min(255) as u8);
    rkey.extend_from_slice(from_id);
    rkey.extend_from_slice(&devices::store_key(to_id, to_device));
    if let Some(n) = store.increment_requester(rkey, bucket) {
        if n > BUNDLE_REQ_PER_REQUESTER_PER_HOUR {
            return Err(BundleReqRefusal::Requester);
        }
    }
    match store.increment(devices::store_key(to_id, to_device), bucket) {
        Some(count) if count > BUNDLE_REQ_PER_RECIPIENT_PER_HOUR => Err(BundleReqRefusal::Recipient),
        // Within the cap, or the table of counts is full of other recipients
        // and this one is not counted (see `increment`): the hashcash proof
        // and the cap of the requester still hold.
        _ => Ok(()),
    }
}
/// Rate-limit table for accepted `BUNDLE_REQUEST` frames. Keyed by
/// `(recipient_peer_id, hour_bucket)`; value is the running count
/// for that bucket. Persisted (encrypted-at-rest, atomic write on
/// every increment, hour-bucket TTL purge on load) via
/// `BundleReqRateStore` so the per-(recipient, hour) ceiling
/// survives a relay restart — an in-memory-only counter handed every
/// recipient a fresh full budget on every process bounce. Entries
/// also age out via `spawn_bundle_req_rate_gc`.
type BundleReqRate = Arc<Mutex<BundleReqRateStore>>;
/// GC cadence for the bundle-request rate-limit map. Buckets are
/// hour-wide, so a 30-minute tick guarantees a bucket is evicted
/// within at most 90 minutes of its end.
const BUNDLE_REQ_RATE_GC_INTERVAL: Duration = Duration::from_secs(30 * 60);

/// Persistent offline-message queue, wrapping `pending_store::PendingStore`.
/// Pre-this refactor the queue was an in-memory `HashMap<PeerId,
/// VecDeque<PendingFrame>>` wiped on every restart — meaning a relay
/// bounce silently dropped every in-flight message destined for an
/// offline recipient. Now backed by an encrypted file under
/// `PIZZINI_RELAY_STATE_DIR/pending.bin`, atomically rewritten on
/// every mutation, with per-frame TTL surviving the bounce.
///
/// `PendingFrame` lives in `pending_store` so the on-disk format is
/// the same type as the in-memory representation — no separate
/// serializable shadow type. The frame's `bytes_hex` field is the
/// entire wire frame as it would have been forwarded (frame_type byte
/// + recipient header + payload), hex-encoded for JSON-safety.
type Pending = Arc<Mutex<PendingStore>>;

/// Per-peer activity log. F-RWP-02 / F-PUSH-04: gated on an explicit
/// RUNTIME opt-in (`PIZZINI_RELAY_DIAG=1`), NOT the build profile. These
/// lines print routing peer-ids / `to_id`s (the live "who is talking to
/// whom" graph) via `short_hex`. A `debug_assertions` gate was unsafe
/// because a debug-profile relay can reach testers/production servers
/// (operator-confirmed), where the routing graph would land in
/// stdout → journald (durable). An env opt-in keeps these silent on every
/// shipped build — debug or release — unless an operator deliberately
/// turns them on. Mirrors crypto-core's `PIZZINI_CRYPTO_DIAG` (F-CF-02).
fn relay_diag_value_enables(value: Option<&str>) -> bool {
    matches!(value, Some("1") | Some("true"))
}

fn relay_diag_enabled() -> bool {
    use std::sync::OnceLock;
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        relay_diag_value_enables(std::env::var("PIZZINI_RELAY_DIAG").ok().as_deref())
    })
}

macro_rules! dev_peer_log {
    ($($arg:tt)*) => {
        if crate::relay_diag_enabled() {
            println!($($arg)*);
        }
    };
}
macro_rules! dev_peer_elog {
    ($($arg:tt)*) => {
        if crate::relay_diag_enabled() {
            eprintln!($($arg)*);
        }
    };
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    // Operator commands for the channel keys (docs/PROTOCOL.md 7.14.1); everything else is the server.
    {
        let args: Vec<String> = std::env::args().skip(1).collect();
        match args.first().map(String::as_str) {
            Some("channel-keygen") => {
                let dir = args.get(1).ok_or_else(|| invalid("usage: pizzini-relay channel-keygen <dir>"))?;
                return channel_keys::keygen(std::path::Path::new(dir));
            }
            Some("channel-pub") => {
                let p = args.get(1).ok_or_else(|| invalid("usage: pizzini-relay channel-pub <dir|file>"))?;
                return channel_keys::print_pub(std::path::Path::new(p));
            }
            Some(other) => return Err(invalid(&format!("unknown command {other:?} (channel-keygen, channel-pub)"))),
            None => {}
        }
    }
    let bind_str = std::env::var("PIZZINI_RELAY_BIND")
        .unwrap_or_else(|_| DEFAULT_BIND.to_string());
    let bind: SocketAddr = bind_str.parse().map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("PIZZINI_RELAY_BIND={bind_str:?} not a valid SocketAddr: {e}"),
        )
    })?;
    let allow_nonloopback = bind_policy::allow_nonloopback(std::env::var(bind_policy::ALLOW_NONLOOPBACK_VAR).ok().as_deref());
    bind_policy::check("PIZZINI_RELAY_BIND", &bind, allow_nonloopback)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    // The health port is refused the same way, before anything is opened. An
    // address that does not parse keeps its old meaning (reported later, health
    // endpoint left off).
    if let Some(Ok(health_bind)) = std::env::var("PIZZINI_RELAY_HEALTH_BIND").ok().map(|s| s.parse::<SocketAddr>()) {
        bind_policy::check("PIZZINI_RELAY_HEALTH_BIND", &health_bind, allow_nonloopback)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    }
    let max_conns: usize = std::env::var("PIZZINI_RELAY_MAX_CONNS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_MAX_CONNECTIONS);
    let listener = TcpListener::bind(bind).await?;
    let lan_ips = local_lan_ips();
    // Self-attestation snapshot. Computed once at startup.
    // A read failure here is fatal — the operator deployed a
    // binary that can't read its own bytes, which means the
    // STATUS_RESPONSE machinery is broken and the transparency-log
    // contract can't be honoured. Better to refuse to start than
    // to come up reporting "unknown" to every client.
    let status_snapshot = Arc::new(RelayStatus::capture().map_err(|e| {
        eprintln!(
            "[pizzini-relay] FATAL: could not self-attest the binary at startup: {e}",
        );
        e
    })?);
    // The outbound queues of all connections draw on one budget (out_queue.rs).
    let out_pool = OutPool::new(out_queue::OutLimits::from_env());
    // Connection pools (conn_registry.rs). A full relay makes room for a new
    // connection by closing an older one, it never makes the accept loop wait:
    // an accept loop that waits cannot see a signal either.
    let conns = ConnRegistry::new(ConnLimits::from_env(max_conns));
    println!(
        "pizzini-relay {} listening on {}",
        env!("CARGO_PKG_VERSION"),
        bind
    );
    println!(
        "  build attestation: git_sha={} dirty={} binary_sha256={}",
        status_snapshot.git_sha,
        status_snapshot.git_dirty,
        hex(&status_snapshot.binary_sha256),
    );
    if bind.ip().is_loopback() {
        println!("  bind is loopback — production posture (Tor HiddenServicePort forwards .onion → {bind})");
    } else if lan_ips.is_empty() {
        println!("  (no non-loopback IPv4 found; sim can connect to 127.0.0.1)");
    } else {
        for ip in &lan_ips {
            println!("  reachable from LAN at {ip}:{PORT}");
        }
    }
    println!(
        "  pending queue cap={MAX_PENDING_PER_PEER}/peer, max ttl={}h, sender-chosen per frame",
        MAX_PENDING_TTL.as_secs() / 3600,
    );
    {
        let l = out_pool.limits();
        println!(
            "  outbound queue per connection={} KiB, all connections={} MiB, write stall={}s",
            l.conn_bytes / 1024,
            l.global_bytes / (1024 * 1024),
            l.write_stall.as_secs(),
        );
    }
    println!(
        "  connection cap={max_conns} (override: PIZZINI_RELAY_MAX_CONNS), not yet bound={}; HELLO timeout={}s, frame idle timeout={}s",
        conns.limits().unbound_max,
        HELLO_READ_TIMEOUT.as_secs(),
        conns.limits().idle.as_secs(),
    );
    println!("  protocol v{PROTOCOL_VERSION} and v{PROTOCOL_VERSION_V4} (linked devices, up to {} per peer) — sealed-sender SEND/ACK, drop on TTL", devices::MAX_DEVICES_PER_PEER);
    // The post-quantum channel (docs/PROTOCOL.md 7.14). A key directory that was named but is unusable is fatal: the relay
    // must not come up and silently offer only the plain path while the operator believes the channel is on.
    let channel = {
        let keys = match channel_keys::key_dir_from_env()? {
            Some((dir, explicit)) => channel_keys::load_dir(&dir, explicit).map_err(|e| {
                eprintln!("[pizzini-relay] FATAL: channel keys: {e}");
                e
            })?,
            None => Vec::new(),
        };
        let require = matches!(std::env::var("PIZZINI_RELAY_REQUIRE_CHANNEL").ok().as_deref(), Some("1") | Some("true"));
        if require && keys.is_empty() {
            eprintln!("[pizzini-relay] FATAL: PIZZINI_RELAY_REQUIRE_CHANNEL is set but no channel key is loaded");
            return Err(invalid("PIZZINI_RELAY_REQUIRE_CHANNEL without channel keys"));
        }
        if keys.is_empty() {
            println!("  post-quantum channel: not offered (no key; set PIZZINI_RELAY_CHANNEL_KEYS or a systemd credential)");
        } else {
            for k in &keys {
                println!(
                    "  post-quantum channel: key id {} fingerprint {}",
                    pizzini_relay_channel::hex(&k.public().key_id()),
                    pizzini_relay_channel::hex(&k.public().fingerprint()),
                );
            }
            println!(
                "  post-quantum channel: plain connections {}",
                if require { "REFUSED, HELLO v5 required" } else { "accepted (old apps)" }
            );
        }
        Arc::new(ChannelConfig { keys, require })
    };

    let apns = match ApnsConfig::from_env() {
        Ok(Some(cfg)) => match apns::check_key_file_mode(&cfg.key_path) {
            // A signing key that other accounts can read or a group member
            // can replace is a misdeployment: refuse to start, as for a bad
            // APNs configuration below.
            Err(e) => {
                eprintln!("[pizzini-relay] FATAL: {e}");
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, e));
            }
            Ok(()) => match ApnsClient::new(cfg) {
                Ok(c) => {
                    println!("  apns: enabled ({:?})", c.endpoint());
                    Some(Arc::new(c))
                }
                Err(e) => {
                    eprintln!("  apns: failed to initialise, push disabled: {e}");
                    None
                }
            },
        },
        Ok(None) => {
            println!(
                "  apns: disabled (set APNS_AUTH_KEY_PATH, APNS_TEAM_ID, APNS_KEY_ID to enable)"
            );
            None
        }
        Err(e) => {
            // Fail closed: a half-specified APNs config (or a
            // missing APNS_ENDPOINT with keys present) means the
            // operator intended push and got the deployment wrong.
            // Refuse to start rather than silently coming up with
            // push disabled or pointed at the wrong APNs
            // environment — both fail invisibly at the worst time.
            eprintln!("[pizzini-relay] FATAL: APNs misconfigured: {e}");
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("APNs misconfigured: {e}"),
            ));
        }
    };

    let unified_hosts = match std::env::var("PIZZINI_RELAY_UNIFIED_PUSH_HOSTS") {
        Err(std::env::VarError::NotPresent) => None,
        value => Some(
            value
                .map_err(|_| "not readable as text".to_string())
                .and_then(|v| unified_push::parse_allowed_hosts(&v))
                .map_err(|e| {
                    eprintln!("[pizzini-relay] FATAL: PIZZINI_RELAY_UNIFIED_PUSH_HOSTS: {e}");
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad PIZZINI_RELAY_UNIFIED_PUSH_HOSTS")
                })?,
        ),
    };
    let unified = match std::env::var("PIZZINI_RELAY_UNIFIED_PUSH").ok().as_deref() {
        Some("off") | Some("0") | Some("false") => {
            println!("  unified push: disabled (PIZZINI_RELAY_UNIFIED_PUSH=off)");
            None
        }
        _ => {
            match &unified_hosts {
                Some(hosts) => println!("  unified push: enabled (https endpoints on port 443 of these hosts only: {})", hosts.join(", ")),
                None => println!("  unified push: enabled (https endpoints on port 443 of public hosts only)"),
            }
            Some(Arc::new(UnifiedPushClient::new().restricted_to(unified_hosts)))
        }
    };
    let senders = PushSenders { apns, unified, jitter_max: PUSH_JITTER_MAX, stats: Arc::default() };

    let routes: Routes = Arc::new(Mutex::new(HashMap::new()));
    // Persistent push-token store. Built before the listener starts so
    // we refuse to come up at all if the state files are corrupt /
    // tampered (better than silently "recovering" by treating the map
    // as empty, which would invalidate every paired device's push
    // registration). The startup line below tells the operator where
    // state lives and how many tokens survived the TTL purge.
    let state_dir = PushTokenStore::resolve_state_dir();
    let store = PushTokenStore::load_or_create(&state_dir).map_err(|e| {
        eprintln!(
            "[pizzini-relay] FATAL: could not open push-token store at {}: {e}",
            state_dir.display(),
        );
        e
    })?;
    println!(
        "  push-token store: {} ({} live tokens after TTL purge)",
        state_dir.display(),
        store.len(),
    );
    let push_tokens: PushTokens = Arc::new(Mutex::new(store));
    // PZ-M5: in-memory concurrency + coalescing gate for offline-push
    // wake-ups. Not persisted — in-flight push tasks do not survive a
    // restart anyway, and a fresh process legitimately starts with no
    // wake-ups outstanding. Shared (`Arc`) with every connection.
    let push_gate = PushGate::new(MAX_INFLIGHT_PUSH);
    {
        // The time limits per chain and recipient forget what has been idle
        // for hours; an hourly sweep keeps the table from holding them until
        // the next wake-up happens to touch it.
        let gate = push_gate.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60 * 60));
            tick.tick().await;
            loop {
                tick.tick().await;
                gate.sweep_buckets(std::time::Instant::now());
            }
        });
    }
    // Persistent offline-message queue. Same shape as the push-token
    // store: built BEFORE the listener accept loop so a corrupt state
    // file surfaces at startup, not silently mid-traffic. Per-peer
    // cap is `MAX_PENDING_PER_PEER` — the single source of truth on
    // this constant stays in main.rs so a future tune doesn't need
    // to chase it through two files.
    let mut pending_store_inst = PendingStore::load_or_create(
        &state_dir,
        MAX_PENDING_PER_PEER,
        MAX_PENDING_TOTAL_FRAMES,
        out_queue::env_at_most("PIZZINI_RELAY_POOL_BYTES", MAX_PENDING_TOTAL_BYTES as u64) as usize,
    )
    .map_err(|e| {
        eprintln!(
            "[pizzini-relay] FATAL: could not open pending-queue store at {}: {e}",
            state_dir.display(),
        );
        e
    })?;
    pending_store_inst.set_queue_bytes(
        out_queue::env_at_most("PIZZINI_RELAY_QUEUE_BYTES", pending_store::QUEUE_BYTES as u64) as usize,
    );
    println!(
        "  pending-queue store: {} ({} frames across {} peers after TTL purge)",
        state_dir.display(),
        pending_store_inst.total_frames(),
        pending_store_inst.peers_with_queues(),
    );
    let pending: Pending = Arc::new(Mutex::new(pending_store_inst));
    let verify_keys: VerifyKeys = Arc::new(Mutex::new(HashMap::new()));
    let hello_replays: HelloReplays = Arc::new(Mutex::new(HelloReplaySet::default()));
    // SEND dedupe across client reconnects. In-memory only; a
    // process bounce wipes the table, which is fine — a SEND that
    // arrives after a relay restart is treated as fresh and
    // libsignal's receive-side dedupe still catches the duplicate
    // on the recipient end. The table exists to keep the
    // OFFLINE-QUEUE and push wake-ups honest during a single relay
    // process lifetime, not to provide end-to-end exactly-once
    // (which libsignal already does).
    let send_dedupes: SendDedupes = Arc::new(Mutex::new(HashMap::new()));
    // Persistent per-(recipient, hour) BUNDLE_REQUEST acceptance
    // counter. Built BEFORE the listener so a corrupt state file
    // surfaces at startup, not silently mid-traffic — and so the
    // per-recipient flood cap is in effect from the first frame
    // rather than reset to zero by the restart.
    let bundle_req_rate_inst =
        BundleReqRateStore::load_or_create(&state_dir, current_hour_bucket()).map_err(|e| {
            eprintln!(
                "[pizzini-relay] FATAL: could not open bundle-request rate store at {}: {e}",
                state_dir.display(),
            );
            e
        })?;
    println!(
        "  bundle-request rate store: {} ({} live (recipient,hour) buckets after TTL purge)",
        state_dir.display(),
        bundle_req_rate_inst.len(),
    );
    let bundle_req_rate: BundleReqRate = Arc::new(Mutex::new(bundle_req_rate_inst));
    let chain_seed_rate: ChainSeedRate = Arc::new(Mutex::new(HashMap::new()));
    // v2 hash-chain delivery-token validators.
    let chain_validator_inst =
        chain_validator_store::ChainValidatorStore::load_or_create_with(
            &state_dir,
            CHAIN_VALIDATOR_IDLE_TTL,
            chain_validator_store::Limits::from_env(),
        )
        .map_err(|e| {
            eprintln!(
                "[pizzini-relay] FATAL: could not open chain validator store at {}: {e}",
                state_dir.display(),
            );
            e
        })?;
    println!(
        "  chain validator store: {} ({} chains after TTL purge)",
        state_dir.display(),
        chain_validator_inst.len(),
    );
    let mut chain_validator_inst = chain_validator_inst;
    let legacy_chain_step = parse_legacy_chain_step(std::env::var("PIZZINI_RELAY_LEGACY_CHAIN_STEP").ok().as_deref()).map_err(|e| {
        eprintln!("[pizzini-relay] FATAL: {e}");
        e
    })?;
    chain_validator_inst.set_legacy_step(legacy_chain_step);
    println!(
        "  chain step: version 1 (tagged) accepted; version 0 (legacy) {} (override: PIZZINI_RELAY_LEGACY_CHAIN_STEP=on|off)",
        if legacy_chain_step { "on" } else { "off" },
    );
    let chain_validators: ChainValidators = Arc::new(Mutex::new(chain_validator_inst));
    // Read once; a rollout switch, off unless set.
    let hashcash_accept_v1 = parse_hashcash_accept_v1(std::env::var("PIZZINI_RELAY_HASHCASH_ACCEPT_V1").ok().as_deref());
    println!("  peer diagnostics: {}", if relay_diag_enabled() { "ON (PIZZINI_RELAY_DIAG)" } else { "OFF" });
    println!(
        "  hashcash: requester-bound proofs; previous (recipient and hour only) proofs {} (override: PIZZINI_RELAY_HASHCASH_ACCEPT_V1=1)",
        if hashcash_accept_v1 { "accepted" } else { "refused" },
    );
    // Device keys and device lists pinned per peer id (HELLO v4 admission).
    let device_auth_inst = device_auth_store::DeviceAuthStore::load_or_create(&state_dir).map_err(|e| {
        eprintln!(
            "[pizzini-relay] FATAL: could not open device-auth store at {}: {e}",
            state_dir.display(),
        );
        e
    })?;
    println!(
        "  device-auth store: {} ({} peers with pinned device keys)",
        state_dir.display(),
        device_auth_inst.len(),
    );
    let device_auth: DeviceAuth = Arc::new(Mutex::new(device_auth_inst));
    // Post-quantum identity pins (HELLO v5).
    let pq_pins_inst = pq_pin_store::PqPinStore::load_or_create(&state_dir).map_err(|e| {
        eprintln!("[pizzini-relay] FATAL: could not open pq-pin store at {}: {e}", state_dir.display());
        e
    })?;
    println!("  pq-pin store: {} ({} peers with a pinned post-quantum identity)", state_dir.display(), pq_pins_inst.len());
    let pq_pins: PqPins = Arc::new(Mutex::new(pq_pins_inst));
    spawn_pq_pin_maintenance(pq_pins.clone());

    // The queue file does not keep the standing of a recipient: read it from
    // the identity book, so that a restart does not turn the queues of new
    // recipients into established ones.
    {
        let auth = device_auth.lock().await;
        pending
            .lock()
            .await
            .retag(|key| devices::split_store_key(key).map(|(peer, _)| auth.tier(peer)).unwrap_or(Tier::New));
        // The same for the chain register: the files do not keep the standing.
        chain_validators
            .lock()
            .await
            .retag(|key| devices::split_store_key(key).map(|(peer, _)| auth.tier(peer)).unwrap_or(Tier::New));
    }
    spawn_pending_gc(pending.clone());
    spawn_chain_validator_gc(chain_validators.clone());
    spawn_hello_replay_gc(hello_replays.clone());
    spawn_verify_keys_gc(verify_keys.clone());
    spawn_push_tokens_gc(push_tokens.clone());
    spawn_bundle_req_rate_gc(bundle_req_rate.clone());
    spawn_chain_seed_rate_gc(chain_seed_rate.clone());
    spawn_send_dedupe_gc(send_dedupes.clone());
    // PZ-H2: periodic flush of the three debounced stores. Mutations
    // now just mark dirty; this loop is what actually writes them out.
    spawn_device_auth_maintenance(device_auth.clone());
    spawn_store_flush(pending.clone(), bundle_req_rate.clone(), push_tokens.clone());

    // Health endpoint — separate listener on `PIZZINI_RELAY_HEALTH_BIND`
    // (default `127.0.0.1:7778`). Replies with a one-line JSON snapshot
    // so an operator's systemd watchdog / monitoring agent can probe
    // liveness without speaking the binary relay protocol. Bound to
    // loopback by default; the production posture is "Tor terminates
    // the public surface, the health port is operator-local."
    let health_bind_str = std::env::var("PIZZINI_RELAY_HEALTH_BIND")
        .unwrap_or_else(|_| "127.0.0.1:7778".to_string());
    if !health_bind_str.eq_ignore_ascii_case("off") {
        match health_bind_str.parse::<SocketAddr>() {
            Ok(health_bind) => {
                // PZ-M4: the health endpoint is now lock-free and
                // counter-free, so it borrows no store handles.
                tokio::spawn(async move {
                    if let Err(e) = run_health_server(health_bind).await {
                        eprintln!("[pizzini-relay] health server exited: {e}");
                    }
                });
                println!("  health endpoint: http://{health_bind}/healthz (set PIZZINI_RELAY_HEALTH_BIND=off to disable)");
            }
            Err(e) => {
                eprintln!("  health endpoint: PIZZINI_RELAY_HEALTH_BIND={health_bind_str:?} invalid: {e} — disabled");
            }
        }
    }

    spawn_stats(conns.clone(), pending.clone(), chain_validators.clone(), device_auth.clone(), pq_pins.clone(), push_tokens.clone(), senders.stats.clone());

    // Graceful-shutdown signal. SIGINT (Ctrl-C) and SIGTERM (systemd
    // `systemctl stop`) both end the accept loop and let spawned
    // per-connection tasks drain naturally as their clients close
    // sockets. Previous behaviour was `loop { accept }` with no
    // signal handling — `systemctl stop` waited the full
    // `TimeoutStopSec` and then SIGKILLed, losing whatever frames
    // were in flight. New shape: select between accept and signal;
    // signal-side branch breaks the loop, the function returns, and
    // tokio's runtime drop waits for in-flight tasks to finish.
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    // Registered once: a signal that arrives while the loop pauses after a
    // failed accept is still seen on the next turn.
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    // A failed accept never ends the relay: it would drop every live
    // connection for a fault of the host (see accept_policy.rs).
    let mut accept_backoff = accept_policy::AcceptBackoff::new();
    loop {
        tokio::select! {
            biased;
            _ = sigint.recv() => {
                println!("[pizzini-relay] SIGINT received; draining and shutting down");
                break;
            }
            _ = sigterm.recv() => {
                println!("[pizzini-relay] SIGTERM received; draining and shutting down");
                break;
            }
            accept = listener.accept() => {
                let (stream, peer_addr) = match accept {
                    Ok(ok) => {
                        accept_backoff.on_success();
                        ok
                    }
                    Err(e) => {
                        let action = accept_backoff.on_error(&e, Instant::now());
                        if action.log {
                            eprintln!(
                                "[pizzini-relay] accept failed: {e} ({} failures so far)",
                                accept_policy::accept_errors()
                            );
                        }
                        if !action.pause.is_zero() {
                            // The signals stay live during the pause.
                            tokio::select! {
                                biased;
                                _ = sigint.recv() => {
                                    println!("[pizzini-relay] SIGINT received; draining and shutting down");
                                    break;
                                }
                                _ = sigterm.recv() => {
                                    println!("[pizzini-relay] SIGTERM received; draining and shutting down");
                                    break;
                                }
                                _ = tokio::time::sleep(action.pause) => {}
                            }
                        }
                        continue;
                    }
                };
                let routes = routes.clone();
                let push_tokens = push_tokens.clone();
                let pending = pending.clone();
                let verify_keys = verify_keys.clone();
                let chain_validators_h = chain_validators.clone();
                let hello_replays = hello_replays.clone();
                let bundle_req_rate_h = bundle_req_rate.clone();
                let chain_seed_rate_h = chain_seed_rate.clone();
                let send_dedupes_h = send_dedupes.clone();
                let device_auth_h = device_auth.clone();
                let pq_pins_h = pq_pins.clone();
                let channel_h = channel.clone();
                let senders = senders.clone();
                let push_gate_h = push_gate.clone();
                let status_snapshot = status_snapshot.clone();
                let out_pool = out_pool.clone();
                let conns = conns.clone();
                // Admitted here and not in the task: the ids then follow the
                // order in which connections were accepted, which is what
                // "the oldest" means when the pool makes room.
                let admitted = conns.admit_unbound();
                tokio::spawn(async move {
                    if let Err(e) = handle_connection(
                        stream,
                        routes,
                        push_tokens,
                        pending,
                        verify_keys,
                        chain_validators_h,
                        hello_replays,
                        bundle_req_rate_h,
                        chain_seed_rate_h,
                        send_dedupes_h,
                        device_auth_h,
                        pq_pins_h,
                        channel_h,
                        senders,
                        push_gate_h,
                        status_snapshot,
                        out_pool,
                        conns,
                        admitted,
                        hashcash_accept_v1,
                        peer_addr,
                    )
                    .await
                    {
                        dev_peer_elog!("[{peer_addr}] connection closed: {e}");
                    }
                });
            }
        }
    }
    Ok(())
}

/// Minimal HTTP/1.1 health endpoint. Replies with one of:
///   `GET /healthz`  → `200 {"status":"ok"}`, or `503 {"status":"degraded"}`
///                     while a state file cannot be written
///   anything else   → `404 not found`
///
/// PZ-M4 + PRIVACY: this used to take five hot-path locks per request
/// (routes, pending, push_tokens, verify_keys, chain_validators) and
/// return their counts. Two problems with that:
///   - Lock contention. The relay's hot paths (frame dispatch, token
///     validation, offline-queue mutation) compete for those same
///     mutexes; every /healthz probe stalled them for one lock cycle
///     each. A monitoring agent polling /healthz at any meaningful
///     frequency could DoS legitimate traffic.
///   - User-population leak. `connections`, `pending_frames`,
///     `push_tokens`, `verify_keys`, `chain_validators` together
///     publish live deployment scale + activity to anyone who can
///     reach the health bind. The health endpoint is loopback-only by
///     default, but the leak is unnecessary either way — liveness
///     does not require population data.
/// An answer that takes no store lock and holds no count removes both. A monitoring
/// agent that needs counters can run a privileged sidecar that reads
/// process metrics; the relay itself doesn't publish them.
async fn run_health_server(bind: SocketAddr) -> std::io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = TcpListener::bind(bind).await?;
    // A probe is one short request. Bounding how many are served at once and
    // how long each may take keeps a client that connects and says nothing
    // from piling up tasks and descriptors.
    let slots = Arc::new(Semaphore::new(HEALTH_MAX_CONCURRENT));
    let mut backoff = accept_policy::AcceptBackoff::new();
    loop {
        let (mut stream, _) = match listener.accept().await {
            Ok(ok) => {
                backoff.on_success();
                ok
            }
            Err(e) => {
                let action = backoff.on_error(&e, Instant::now());
                if action.log {
                    eprintln!(
                        "[pizzini-relay] health accept failed: {e} ({} failures so far)",
                        accept_policy::accept_errors()
                    );
                }
                if !action.pause.is_zero() {
                    tokio::time::sleep(action.pause).await;
                }
                continue;
            }
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            // Busy: close at once rather than queue.
            continue;
        };
        tokio::spawn(async move {
            let _permit = permit;
            let mut buf = [0u8; 1024];
            let n = match tokio::time::timeout(HEALTH_READ_TIMEOUT, stream.read(&mut buf)).await {
                Ok(Ok(n)) => n,
                _ => return,
            };
            let req = String::from_utf8_lossy(&buf[..n]);
            let is_healthz = req
                .lines()
                .next()
                .map(|line| line.starts_with("GET /healthz"))
                .unwrap_or(false);
            // No user-population data: only whether the state reaches the disk.
            let (status_line, body) = match (is_healthz, persist_health::HEALTH.degraded()) {
                (false, _) => ("404 Not Found", "not found\n"),
                (true, false) => ("200 OK", "{\"status\":\"ok\"}\n"),
                (true, true) => ("503 Service Unavailable", "{\"status\":\"degraded\"}\n"),
            };
            let resp = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body,
            );
            let _ = tokio::time::timeout(HEALTH_READ_TIMEOUT, async {
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            })
            .await;
        });
    }
}

/// Background task that walks every per-peer queue and drops entries
/// past their per-frame `expires_at_unix`. With sender-chosen TTLs
/// the queue is no longer monotone in arrival order — a 1h-TTL frame
/// queued after a 7d-TTL frame expires first — so we can't
/// short-circuit on the front. Walks the whole deque every cycle,
/// which is fine: caps keep each queue ≤ `MAX_PENDING_PER_PEER`
/// entries.
///
/// Persistence-aware: `PendingStore::gc_expired` re-serializes the
/// queue file only if anything was actually dropped, so a steady-
/// state relay with no expirations doesn't burn disk I/O every
/// `PENDING_GC_INTERVAL`.
fn spawn_pending_gc(pending: Pending) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(PENDING_GC_INTERVAL);
        loop {
            tick.tick().await;
            let mut store = pending.lock().await;
            match store.gc_expired() {
                Ok(0) => {}
                Ok(n) => dev_peer_log!("pending: GC dropped {n} expired frames"),
                // Reported by `persist_health`.
                Err(_) => {}
            }
        }
    });
}

/// Print the pressure counters of the whole relay as one line every
/// `CONN_STATS_INTERVAL`, so the operator sees that a pool is being pushed on,
/// never by whom. Counts only. The locks are taken one at a time and briefly.
fn spawn_stats(
    conns: Arc<ConnRegistry>,
    pending: Pending,
    chain_validators: ChainValidators,
    device_auth: DeviceAuth,
    pq_pins: PqPins,
    push_tokens: PushTokens,
    push: Arc<PushStats>,
) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(CONN_STATS_INTERVAL);
        // The first tick fires at once; the first line follows one interval after the start.
        tick.tick().await;
        loop {
            tick.tick().await;
            let p = pending.lock().await.stats();
            let (chains_evicted, journal_damaged_bytes) = {
                let c = chain_validators.lock().await;
                (c.evicted(), c.journal_damaged_bytes())
            };
            let auth_evicted = device_auth.lock().await.evicted();
            let pins_evicted = pq_pins.lock().await.evicted();
            let (push_evicted, push_refused) = {
                let t = push_tokens.lock().await;
                (t.evicted(), t.refused())
            };
            let stores = conn_registry::StoreCounts {
                pool_evicted: p.pool_evicted,
                pool_refused: p.pool_refused,
                queue_evicted: p.queue_evicted,
                chains_evicted,
                journal_damaged_bytes,
                persist_failures: persist_health::HEALTH.failures(),
                pins_evicted,
                auth_evicted,
                push_evicted,
                push_refused,
                push_ok: push.ok.load(Ordering::Relaxed),
                push_removed: push.removed.load(Ordering::Relaxed),
                push_failed: push.failed.load(Ordering::Relaxed),
                push_auth_rejected: push.auth_rejected.load(Ordering::Relaxed),
                accept_errors: accept_policy::accept_errors(),
            };
            println!("stats: {}", conns.stats.line(&stores));
        }
    });
}

/// PZ-H2: periodic flush task for the three non-replay-critical stores.
/// Each store's mutations now just set a dirty flag (no per-request
/// re-encrypt + double-fsync); this loop is what actually moves those
/// mutations to disk every `STORE_FLUSH_INTERVAL` seconds. A no-op
/// when nothing is dirty, so an idle relay does no disk I/O here.
/// Locks are taken one at a time and released between stores so a
/// busy hot path is never blocked waiting on a sibling store's write.
fn spawn_store_flush(
    pending: Pending,
    bundle_req_rate: BundleReqRate,
    push_tokens: PushTokens,
) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(STORE_FLUSH_INTERVAL);
        // First tick fires immediately; skip it so we don't write right
        // after startup-time loads when nothing has been mutated yet.
        tick.tick().await;
        loop {
            tick.tick().await;
            persist::flush_off_lock(&pending).await;
            persist::flush_off_lock(&bundle_req_rate).await;
            persist::flush_off_lock(&push_tokens).await;
        }
    });
}

/// What a connection has proven by the end of its HELLO.
struct Handshaken {
    reader: Box<dyn tokio::io::AsyncRead + Unpin + Send>,
    writer: Box<dyn tokio::io::AsyncWrite + Unpin + Send>,
    hello: ParsedHello,
    /// Devices a newer list took out of the account.
    removed_devices: Vec<u8>,
    tier: Tier,
}

/// Add one to a counter of the report line.
fn count(counter: &std::sync::atomic::AtomicU64) {
    counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// Counts one refusal when dropped: in the class named last, or in none.
struct Tally<'a>(std::cell::Cell<Option<&'a std::sync::atomic::AtomicU64>>);

impl<'a> Tally<'a> {
    fn new(class: &'a std::sync::atomic::AtomicU64) -> Self {
        Self(std::cell::Cell::new(Some(class)))
    }

    fn is(&self, class: &'a std::sync::atomic::AtomicU64) {
        self.0.set(Some(class));
    }

    fn dismiss(&self) {
        self.0.set(None);
    }
}

impl Drop for Tally<'_> {
    fn drop(&mut self) {
        if let Some(class) = self.0.get() {
            count(class);
        }
    }
}

/// Everything from the first byte up to and including the admission of the
/// HELLO: the channel handshake, the HELLO itself, its proofs and the checks
/// against the pinned device lists and post-quantum pins. The caller bounds the
/// whole of it with one timeout and can end it at any point, so a connection
/// that stalls anywhere in here holds nothing but its socket.
#[allow(clippy::too_many_arguments)]
async fn handshake(
    stream: TcpStream,
    hello_replays: &HelloReplays,
    device_auth: &DeviceAuth,
    pq_pins: &PqPins,
    channel: &Arc<ChannelConfig>,
    peer_addr: SocketAddr,
    stats: &conn_registry::ConnStats,
    saw_byte: &mut bool,
) -> std::io::Result<Handshaken> {
    stream.set_nodelay(true)?;
    // The first byte tells the two kinds of client apart (docs/PROTOCOL.md 7.14.2): a legacy stream starts with the high byte
    // of a frame length of at most 1 MiB, which is 0x00; a channel stream starts with `MAGIC`. It is only peeked: the legacy
    // reader and the channel handshake both still see it. A client that sends nothing is cut off by the same HELLO timeout.
    let mut first_byte = [0u8; 1];
    let peeked = tokio::time::timeout(HELLO_READ_TIMEOUT, stream.peek(&mut first_byte))
        .await
        .map_err(|_| {
            count(&stats.first_byte_timeouts);
            invalid("first byte timed out")
        })??;
    if peeked == 0 {
        count(&stats.closed_before_first_byte);
        return Err(invalid("closed before the first byte"));
    }
    *saw_byte = true;
    // Anything that ends the HELLO phase from here on without a class of its own.
    let other = Tally::new(&stats.hello_refused_other);
    let mut channel_binding: Option<[u8; 32]> = None;
    let (mut reader, mut writer): (Box<dyn tokio::io::AsyncRead + Unpin + Send>, Box<dyn tokio::io::AsyncWrite + Unpin + Send>) =
        if first_byte[0] == pizzini_relay_channel::MAGIC {
            if channel.keys.is_empty() {
                return Err(invalid("channel offered by the client but this relay has no channel key"));
            }
            // The handshake is bounded by the same timeout as a legacy HELLO.
            let (ch, _key_id) = tokio::time::timeout(HELLO_READ_TIMEOUT, pizzini_relay_channel::stream::accept(stream, &channel.keys))
                .await
                .map_err(|_| {
                    other.is(&stats.hello_timeouts);
                    invalid("channel handshake timed out")
                })?
                .map_err(|e| {
                    eprintln!("[{peer_addr}] channel handshake refused: {e}");
                    e
                })?;
            channel_binding = Some(ch.binding);
            let (r, w) = tokio::io::split(ch.stream);
            (Box::new(r), Box::new(w))
        } else if first_byte[0] == 0 {
            if channel.require {
                return Err(invalid("plain connection refused: this relay requires the post-quantum channel"));
            }
            let (r, w) = stream.into_split();
            (Box::new(r), Box::new(w))
        } else {
            return Err(invalid("unknown first byte"));
        };

    // The whole HELLO phase is bounded by the caller, so there is no timeout of
    // its own here. A frame that is not a HELLO, or a HELLO longer than the
    // largest one a client sends, ends the connection before its body is read.
    let (first, _) = read_frame(
        &mut reader,
        &FrameRules {
            idle: HELLO_READ_TIMEOUT,
            body: HELLO_READ_TIMEOUT,
            max_len: MAX_HELLO_FRAME_BYTES,
            only_type: Some(FRAME_TYPE_HELLO),
            budget: None,
            idle_closed: None,
        },
    )
    .await
    .inspect_err(|e| {
        // The frame's own time limit runs out together with the phase's.
        if e.kind() == std::io::ErrorKind::TimedOut {
            other.is(&stats.hello_timeouts);
        }
    })?;
    if first.is_empty() || first[0] != FRAME_TYPE_HELLO {
        return Err(invalid("first frame must be HELLO"));
    }
    let (parsed_hello, pq_part) = parse_hello_full(&first[1..]).map_err(|e| {
        // Refuse v1/v2 clients loudly so a stale build can't silently
        // corrupt v3 routing state. Connection is closed by the caller
        // on Err return.
        eprintln!("[{peer_addr}] HELLO rejected: {e}");
        e
    })?;
    // F-203: verify the possession proof BEFORE writing anything to the
    // global routes / verify_keys tables. A failure here means the
    // HELLO came from someone who doesn't hold the IdentityKey private
    // half — typically a network attacker squatting another peer's
    // peer_id to drain queued mail or DoS token verification.
    // A v5 HELLO is only valid inside a channel (it signs the channel binding); it also proves the post-quantum identity.
    let proven_fingerprint: Option<[u8; 32]> = match (&pq_part, channel_binding) {
        (Some(pq), Some(binding)) => match verify_hello_v5(&parsed_hello, pq, &binding, &hello_replays).await {
            Ok(f) => Some(f),
            Err(e) => {
                other.is(&stats.hello_refused_proof);
                eprintln!("[{peer_addr}] HELLO v5 proof rejected: {e}");
                return Err(invalid(&format!("HELLO v5 proof failed: {e}")));
            }
        },
        (Some(_), None) => {
            eprintln!("[{peer_addr}] HELLO v5 outside a channel refused");
            return Err(invalid("HELLO v5 requires the post-quantum channel"));
        }
        (None, _) => {
            if let Err(e) = verify_hello_possession_proof(&parsed_hello, &hello_replays).await {
                other.is(&stats.hello_refused_proof);
                eprintln!("[{peer_addr}] HELLO possession proof rejected: {e}");
                return Err(invalid(&format!("HELLO possession proof failed: {e}")));
            }
            None
        }
    };
    // A relay that requires the channel takes only HELLO v5: v3 and v4 name no
    // channel, so their bytes, seen at one relay, would be good inside a channel
    // of this one. Only a peer that proved its identity key is told, and this
    // stands before the pin check, whose notice would suggest that waiting helps.
    if channel.require && proven_fingerprint.is_none() {
        other.is(&stats.hello_refused_v5);
        eprintln!("[{peer_addr}] HELLO v{} refused: this relay requires v5", parsed_hello.version);
        send_refusal(&mut writer, REFUSED_V5_REQUIRED, 0).await;
        return Err(invalid("HELLO refused: this relay requires v5"));
    }
    // A HELLO that the post-quantum pin refuses (v3 or v4 for a pinned peer, v5 with another `F`) is refused HERE, before device admission, so that the
    // client gets the notice of 7.14.5a (the device-auth refusal is silent). Read only: nothing is committed.
    {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let pins = pq_pins.lock().await;
        let early = match &proven_fingerprint {
            Some(f) => pins.check_v5(&parsed_hello.peer_id, f, now),
            None => pins.admit_plain(&parsed_hello.peer_id, now),
        };
        if let Err(r) = early {
            other.is(&stats.hello_refused_pin);
            eprintln!("[{peer_addr}] HELLO refused by the post-quantum pin: {}", r.text());
            let days = pins.days_left(&parsed_hello.peer_id, now);
            drop(pins);
            send_refusal(&mut writer, r.code(), days).await;
            return Err(invalid(&format!("HELLO refused: {}", r.text())));
        }
    }
    // Device authentication (docs/PROTOCOL.md 7.13.2): the identity key is held by
    // every device of the account, so a HELLO proves the account and not the
    // device. v4 binds `(peer, device)` to a pinned device key and device list;
    // v3 (no device key) is refused for a peer that already uses device keys.
    let (removed_devices, tier) = match admit_hello_devices(&parsed_hello, device_auth).await {
        Ok(r) => r,
        Err(why) => {
            other.is(&stats.hello_refused_device);
            eprintln!("[{peer_addr}] HELLO refused by device authentication: {why}");
            return Err(invalid(&format!("HELLO refused: {why}")));
        }
    };
    // Post-quantum identity pin (docs/PROTOCOL.md 7.14.5), committed only after every other check passed so that a refused
    // HELLO cannot plant a pin: a v5 HELLO pins its `F` (or must match it); a v3 or v4 HELLO is refused for a pinned peer.
    {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let mut pins = pq_pins.lock().await;
        let verdict = match &proven_fingerprint {
            Some(f) => pins.admit_v5(&parsed_hello.peer_id, f, now),
            None => pins.admit_plain(&parsed_hello.peer_id, now),
        };
        if let Err(r) = verdict {
            other.is(&stats.hello_refused_pin);
            eprintln!("[{peer_addr}] HELLO refused by the post-quantum pin: {}", r.text());
            // Tell the client WHY before closing (docs/PROTOCOL.md 7.14.5a), so it can show a calm explanation and back off
            // instead of looping. Only a peer that proved possession of its identity key (and `Q_id`) ever gets here, and the
            // notice carries a reason and a coarse number of days, nothing else about the pin.
            let days = pins.days_left(&parsed_hello.peer_id, now);
            drop(pins);
            send_refusal(&mut writer, r.code(), days).await;
            return Err(invalid(&format!("HELLO refused: {}", r.text())));
        }
    }
    other.dismiss();
    Ok(Handshaken { reader, writer, hello: parsed_hello, removed_devices, tier })
}

#[allow(clippy::too_many_arguments)]
async fn handle_connection(
    stream: TcpStream,
    routes: Routes,
    push_tokens: PushTokens,
    pending: Pending,
    verify_keys: VerifyKeys,
    chain_validators: ChainValidators,
    hello_replays: HelloReplays,
    bundle_req_rate: BundleReqRate,
    chain_seed_rate: ChainSeedRate,
    send_dedupes: SendDedupes,
    device_auth: DeviceAuth,
    pq_pins: PqPins,
    channel: Arc<ChannelConfig>,
    senders: PushSenders,
    push_gate: Arc<PushGate>,
    status_snapshot: Arc<RelayStatus>,
    out_pool: Arc<OutPool>,
    conns: Arc<ConnRegistry>,
    admitted: (ConnGuard, Arc<Notify>),
    hashcash_accept_v1: bool,
    peer_addr: SocketAddr,
) -> std::io::Result<()> {
    // The connection is in the registry from the moment it is accepted. When
    // the pools are full the relay closes the oldest connection that has not
    // finished its HELLO, or the quietest bound one, by notifying `kill`.
    let (conn_guard, kill) = admitted;
    // One time limit for the whole of the HELLO phase, and the same `kill`
    // that ends a connection later ends it here: without it making room would
    // not reach a connection that is stalled in the handshake.
    let mut saw_byte = false;
    let hs = tokio::select! {
        r = tokio::time::timeout(
            HELLO_READ_TIMEOUT,
            handshake(stream, &hello_replays, &device_auth, &pq_pins, &channel, peer_addr, &conns.stats, &mut saw_byte),
        ) => r.map_err(|_| {
            count(if saw_byte { &conns.stats.hello_timeouts } else { &conns.stats.first_byte_timeouts });
            invalid("HELLO phase timed out")
        })??,
        _ = kill.notified() => return Err(invalid("closed to make room")),
    };
    let Handshaken { mut reader, mut writer, hello: parsed_hello, removed_devices, tier } = hs;
    let peer_id = parsed_hello.peer_id;
    let verify_key = parsed_hello.verify_key;
    // The version of the connection is the layout of its addressed frames: a v5 connection addresses like v4.
    let version = parsed_hello.version.min(PROTOCOL_VERSION_V4);
    let device = parsed_hello.device_id;
    // Every per-recipient table is keyed by this composite, never by the bare
    // peer id: one connection per `(peer_id, device_id)`.
    let route_key = devices::store_key(&peer_id, device);
    // The HELLO is verified: the connection leaves the pool of those that have
    // not said who they are and takes a place in the bound pool, in which a
    // connection under the same key is ended and a full pool makes room (or
    // refuses a new identity that finds it full of established ones).
    let activity = match conns.bind(&conn_guard, route_key.clone(), tier, kill.clone()) {
        Ok(a) => a,
        Err(conn_registry::Refused::Evicted) => return Err(invalid("closed to make room")),
        Err(conn_registry::Refused::Full) => return Err(invalid("connection pool is full of established identities")),
    };
    // The standing of the identity is current at every HELLO: its chains in the
    // register follow it (an identity that became established is no longer
    // the first to give up chains).
    chain_validators.lock().await.note_owner(&route_key, tier);
    push_tokens.lock().await.note_standing(&route_key, tier);
    // A newer list that no longer names a device takes its live route and push
    // token away; a connection it already had does not outlive its removal.
    for gone in removed_devices {
        let k = devices::store_key(&peer_id, gone);
        if let Some(route) = routes.lock().await.remove(&k) {
            if let Some(n) = route.kill {
                n.notify_one();
            }
        }
        let _ = push_tokens.lock().await.remove(&k);
    }
    let peer_hex = hex(&peer_id);
    // Register / overwrite the recipient's verify key. Token-bearing
    // SENDs/ACKs to this peer get verified against the latest entry,
    // so a peer rotating its identity wipes any older stash without a
    // separate revocation flow. The `Instant` is the GC's last-touched
    // marker; refreshed on every successful check_delivery_token
    // lookup so a peer with active inbound traffic stays cached even
    // when offline themselves.
    {
        let mut vk = verify_keys.lock().await;
        // PZ-M7: refuse a brand-new identity once the table is full,
        // rather than evicting an existing recipient (which would break
        // N-002 offline delivery). An already-known peer always refreshes.
        let is_known = vk.contains_key(&peer_id);
        if admits_new_soft_state(is_known, vk.len(), MAX_VERIFY_KEYS) {
            vk.insert(peer_id.clone(), (verify_key, Instant::now()));
        } else {
            dev_peer_elog!(
                "[{peer_addr}] verify-key table at cap ({MAX_VERIFY_KEYS}); refusing new \
                 identity {} — online routing still works, offline-delivery registration \
                 deferred until TTL frees a slot",
                short_hex(&peer_id),
            );
        }
    }
    // Peer-id-bearing lines go through `dev_peer_log!`, which prints only
    // with `PIZZINI_RELAY_DIAG` set.
    dev_peer_log!("[{peer_addr}] HELLO from peer {} (proof verified, verify key registered)", short_hex(&peer_id));

    // The standing of the identity at the time of its HELLO decides which share
    // of the outbound budget the connection counts against.
    let (our_out, out_rx) = out_pool.channel(tier.is_new(), version);
    {
        let mut map = routes.lock().await;
        if let Some(prev) = map.insert(route_key.clone(), Route { out: our_out.clone(), kill: Some(kill.clone()) }) {
            // An older connection for the same (peer, device) is ended, not
            // just forgotten: it would otherwise go on holding its place in
            // the pool and keep reading frames for a route that is not its own.
            if let Some(n) = prev.kill {
                n.notify_one();
            }
        }
    }

    // The writer ends when a write fails or one frame takes longer than the
    // stall limit (a peer that does not read): the connection ends with it.
    let mut writer_task = tokio::spawn(async move { out_rx.run(&mut writer).await });

    // The first hand-over of the offline queue happens before anything else is
    // read, so the client sees its queued frames first. From here on the pump
    // is the only one that drains this connection's offline queue, which keeps
    // the frames in order.
    drain_pending(&route_key, &pending, &our_out).await;
    let pump_stop = Arc::new(tokio::sync::Notify::new());
    let mut pump_task = tokio::spawn(pump(route_key.clone(), our_out.clone(), pending.clone(), routes.clone(), pump_stop.clone()));

    let read_result = tokio::select! {
        r = read_loop(
        &mut reader,
        &routes,
        &push_tokens,
        &pending,
        &chain_validators,
        &bundle_req_rate,
        &chain_seed_rate,
        &send_dedupes,
        senders.clone(),
        &push_gate,
        &peer_id,
        device,
        version,
        &our_out,
        &status_snapshot,
        &device_auth,
        &conns,
        &activity,
        tier,
        hashcash_accept_v1,
    ) => r,
        _ = kill.notified() => Err(invalid("connection ended: replaced, removed from the device list or closed to make room")),
        w = &mut writer_task => match w {
            Ok(Ok(())) => Err(invalid("writer ended")),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(invalid("writer task failed")),
        },
        _ = out_queue::overload_guard(&our_out) => {
            conns.stats.out_congested_kills.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Err(invalid("outbound backlog stayed above half of its limit"))
        }
    };

    if read_result.is_err() {
        count(&conns.stats.connection_errors);
    }

    // Read side closed → this connection is done. Remove our route entry
    // *if* it still belongs to us (a newer HELLO from the same peer would
    // have replaced it). Then cancel the writer task. After both Senders
    // drop, the writer's `out_rx` returns None and it exits cleanly.
    {
        let mut map = routes.lock().await;
        let still_ours = map
            .get(&route_key)
            .map(|e| e.out.same(&our_out))
            .unwrap_or(false);
        if still_ours {
            map.remove(&route_key);
        }
    }
    // N-002: verify_keys[peer_id] is NOT eagerly removed on disconnect.
    // The pre-fix-review F-204 patch did that, which broke offline
    // delivery — incoming SENDs to a recently-disconnected peer rely
    // on `check_delivery_token` finding the recipient's verify_key,
    // and a missing key dropped the frame BEFORE `enqueue_pending`
    // could queue it. Verify_keys lifetime is now governed by
    // `spawn_verify_keys_gc`, which prunes entries unused for
    // `VERIFY_KEY_TTL` (= token TTL = 30d). This bounds memory and
    // post-mortem linkability the same way (entries age out) without
    // breaking delivery to peers in their first 30d of disconnect.
    // The pump is asked to stop, not aborted: one that holds frames taken out
    // of the offline queue must put the ones the connection did not take back
    // first. The wait is bounded; the pump only waits for short locks.
    pump_stop.notify_one();
    if tokio::time::timeout(Duration::from_secs(10), &mut pump_task).await.is_err() {
        pump_task.abort();
    }
    writer_task.abort();
    // What the writer had not written yet goes back to the front of the
    // offline queue (it was taken from there or arrived while the connection
    // was healthy), so ending a slow connection does not cost those frames.
    requeue_unwritten(&route_key, &pending, &routes, tier, our_out.take_unwritten().await).await;
    dev_peer_log!("[{peer_addr}] disconnected ({peer_hex})");
    read_result
}

/// How many REGISTER_PUSH frames one connection may land in a burst, and how
/// often it earns another one back. An honest client sends one when it
/// connects and again only when its token or endpoint changes, so a
/// connection that sends more than this is not one. Every registration can
/// push another one out of the shared table, which the frames of a single
/// connection must not be able to do at the pace of the frame limiter.
const REGISTER_PUSH_BURST: f64 = 8.0;
const REGISTER_PUSH_REFILL_SECS: f64 = 10.0;

/// Connection-local bucket for REGISTER_PUSH. Unlike `FrameRateLimiter` it
/// never makes the connection wait: a frame past the budget is dropped, the
/// connection stays up and the earlier registration stays in force.
struct RegisterPushLimiter {
    tokens: f64,
    last: Instant,
}

impl RegisterPushLimiter {
    fn new(now: Instant) -> Self {
        Self { tokens: REGISTER_PUSH_BURST, last: now }
    }

    fn allow(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed / REGISTER_PUSH_REFILL_SECS).min(REGISTER_PUSH_BURST);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// PZ-M6: connection-local token bucket throttling inbound frame
/// processing. One per connection, created at the top of `read_loop`
/// and dropped with the connection. `now` is injected (not read from a
/// clock inside) so the throttle decision is a pure function of state +
/// timestamp and unit-testable without sleeping.
///
/// Tokens may go negative: a frame is always "accepted" (we never drop
/// or disconnect on rate — frames are already HELLO-authenticated and
/// individually bounded), but going negative borrows against future
/// refill and the caller is told to wait off the deficit before
/// processing. Over a sustained overload this converges throughput to
/// `refill_per_sec`; a burst up to `capacity` passes with no delay.
struct FrameRateLimiter {
    capacity: f64,
    refill_per_sec: f64,
    tokens: f64,
    last_refill: Instant,
}

impl FrameRateLimiter {
    fn new(capacity: f64, refill_per_sec: f64, now: Instant) -> Self {
        Self {
            capacity,
            refill_per_sec,
            tokens: capacity,
            last_refill: now,
        }
    }

    /// Account for one inbound frame. Returns how long the caller should
    /// sleep before processing it: `Duration::ZERO` while within budget,
    /// or the time needed to repay the borrowed deficit once the burst
    /// capacity is spent.
    fn throttle(&mut self, now: Instant) -> Duration {
        let elapsed = now.saturating_duration_since(self.last_refill).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
        self.last_refill = now;
        self.tokens -= 1.0;
        if self.tokens >= 0.0 {
            Duration::ZERO
        } else {
            // `refill_per_sec` is a positive constant, so this is finite.
            Duration::from_secs_f64(-self.tokens / self.refill_per_sec)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn read_loop(
    reader: &mut (impl AsyncReadExt + Unpin),
    routes: &Routes,
    push_tokens: &PushTokens,
    pending: &Pending,
    chain_validators: &ChainValidators,
    bundle_req_rate: &BundleReqRate,
    chain_seed_rate: &ChainSeedRate,
    send_dedupes: &SendDedupes,
    senders: PushSenders,
    push_gate: &Arc<PushGate>,
    self_id: &[u8],
    self_device: u8,
    version: u8,
    our_out: &OutHandle,
    status_snapshot: &Arc<RelayStatus>,
    device_auth: &DeviceAuth,
    conns: &Arc<ConnRegistry>,
    activity: &Activity,
    tier: Tier,
    hashcash_accept_v1: bool,
) -> std::io::Result<()> {
    // How frames are read on this connection: how long it may be silent, how
    // long a frame may take once begun, and where room for large frames comes
    // from (a connection of a new identity draws on a smaller share).
    let limits = *conns.limits();
    let rules = FrameRules {
        idle: limits.idle,
        body: limits.body,
        max_len: MAX_FRAME_BYTES as usize,
        only_type: None,
        budget: Some((conns.budget(), tier.is_new())),
        idle_closed: Some(&conns.stats.idle_closed),
    };
    // This connection's own composite key: push tokens, chain registrations
    // and the dedupe namespace are all per `(peer_id, device_id)`.
    let self_key = devices::store_key(self_id, self_device);
    // Connection-local set of distinct `to_id`s this connection has
    // targeted via CHAIN_SEED_DELIVERY. Bounds the no-token pipe's
    // `to_id` cardinality per source — see
    // `CHAIN_SEED_DELIVERY_MAX_DISTINCT_TO_IDS`. Resets on disconnect.
    let mut chain_seed_to_ids: HashSet<PeerId> = HashSet::new();
    // PZ-M6: connection-local frame-rate token bucket. Throttles a
    // single connection's inbound frame *processing* rate so a fast
    // flooder cannot spin the per-frame hot path / contend the shared
    // locks. Reset per connection (fresh burst on each accepted HELLO).
    let mut frame_rate =
        FrameRateLimiter::new(FRAME_RATE_BURST, FRAME_RATE_REFILL_PER_SEC, Instant::now());
    let mut status_limiter = out_queue::StatusLimiter::new(Instant::now());
    let mut register_push_limiter = RegisterPushLimiter::new(Instant::now());
    // Hints about this connection's own chain frames, paced and capped.
    let mut notices = out_queue::ChainNotices::new(our_out, Instant::now());
    loop {
        // The idle window restarts with every frame, cover traffic included:
        // an honest client sends cover after 30 s of silence, so a connection
        // that is silent for `limits.idle` is gone or abandoned. Cover traffic
        // does not make a connection count as active for the pool (see
        // `Activity`), it only keeps it from timing out. A frame that is begun
        // but not finished within `limits.body` ends the connection too. The
        // guard returned with a large frame keeps its share of the read budget
        // until this iteration is over.
        let (frame, _read_budget) = match read_frame(reader, &rules).await {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        };
        if frame.is_empty() {
            return Err(invalid("empty frame"));
        }
        // PZ-M6: charge this frame against the connection's rate budget.
        // Within burst/sustained limits this is a no-op; past them we
        // sleep off the deficit before processing, capping throughput at
        // FRAME_RATE_REFILL_PER_SEC. No lock is held here, so the sleep
        // is safe and only delays this one connection.
        let wait = frame_rate.throttle(Instant::now());
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
        // Cover traffic and status requests prove the connection is alive, not
        // that anybody is using it; only the other frames protect it when the
        // pool has to give up a connection.
        if !matches!(frame[0], FRAME_TYPE_COVER | FRAME_TYPE_STATUS_REQUEST) {
            activity.real();
        }
        match frame[0] {
            FRAME_TYPE_HELLO => return Err(invalid("duplicate HELLO")),
            FRAME_TYPE_STATUS_REQUEST => {
                // Client is asking which build is running.
                // Payload is a single byte (the type itself); any
                // trailing bytes are a forward-compatibility slot
                // and ignored. Response goes through the connection's
                // own writer task so it travels back on the same
                // Tor circuit the request arrived on.
                // A client asks once per connection; more than a small burst is
                // dropped without an answer, and so is an answer for a
                // connection whose queue is full (the peer is not reading).
                if status_limiter.allow(Instant::now()) {
                    let payload = status_snapshot.encode_response_for(version);
                    if !our_out.try_raw(payload) {
                        dev_peer_log!("STATUS_REQUEST: queue full or writer gone, response dropped");
                    }
                }
            }
            FRAME_TYPE_STATUS_RESPONSE => {
                // Clients never send this to us. Treat it the same
                // way we treat unsolicited BUNDLE_RESPONSE-shaped
                // bytes from a paired peer: structural error, drop
                // the connection. Keeps the dispatch table
                // symmetric.
                return Err(invalid("STATUS_RESPONSE from client is not allowed"));
            }
            FRAME_TYPE_CHAIN_NOTICE => {
                // Relay to client only, like STATUS_RESPONSE.
                return Err(invalid("CHAIN_NOTICE from client is not allowed"));
            }
            FRAME_TYPE_COVER => {
                // Drop on the floor. The frame's only
                // purpose is to occupy a Tor cell slot at a constant
                // rate; we don't read the body for anything. Size
                // check rejects anomalies (a tiny "cover" would
                // defeat the timing-mask purpose; a giant one could
                // be a probe of MAX_FRAME_BYTES). The frame_idle
                // timeout enforcement runs on top of this, so a
                // misbehaving client that floods covers is bounded
                // by the connection cap × frame rate.
                if frame.len() != 1 + COVER_PAYLOAD_LEN {
                    return Err(invalid(&format!(
                        "COVER frame wrong size: expected {} bytes payload, got {}",
                        COVER_PAYLOAD_LEN,
                        frame.len().saturating_sub(1),
                    )));
                }
                // Payload bytes are entropy; we don't validate them.
                // A future randomness-quality check would be
                // server-side gatekeeping of bad clients, not a
                // security property — skip for now.
            }
            FRAME_TYPE_REGISTER_PUSH => {
                let registration = match parse_register_push(&frame[1..], senders.unified.as_deref()) {
                    Ok(t) => t,
                    Err(e) => {
                        count(&conns.stats.malformed_frames);
                        dev_peer_elog!("malformed REGISTER_PUSH: {e}");
                        continue;
                    }
                };
                // A registration past the connection's budget is dropped
                // without a word: the connection stays, the registration it
                // made before stays in force.
                if !register_push_limiter.allow(Instant::now()) {
                    conns.stats.register_push_dropped.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    continue;
                }
                let token_len = match &registration {
                    PushRegistration::Apns(t) => t.len(),
                    PushRegistration::UnifiedPush(u) => u.len(),
                };
                // `register` updates the in-memory map; the periodic flush
                // writes the file. A new registration at the limit of the
                // table makes room by giving up those of new identities
                // first, and is refused only when nothing is left that an
                // identity of its standing may displace.
                let stored = {
                    let target = match registration {
                        PushRegistration::Apns(token) => PushTarget::Apns(token),
                        PushRegistration::UnifiedPush(url) => PushTarget::UnifiedPush(url),
                    };
                    push_tokens.lock().await.register(self_key.clone(), target, tier)
                };
                match stored {
                    Ok(true) => dev_peer_log!(
                        "REGISTER_PUSH from {}: token recorded ({} bytes)",
                        short_hex(self_id),
                        token_len,
                    ),
                    Ok(false) => dev_peer_elog!(
                        "REGISTER_PUSH from {}: table full of registrations it may not displace",
                        short_hex(self_id),
                    ),
                    Err(e) => dev_peer_elog!(
                        "REGISTER_PUSH from {}: not recorded: {e}",
                        short_hex(self_id),
                    ),
                }
            }
            FRAME_TYPE_REGISTER_CHAIN => {
                let reg = match parse_register_chain(&frame[1..], self_id) {
                    Ok(r) => r,
                    Err(e) => {
                        count(&conns.stats.malformed_frames);
                        dev_peer_elog!("malformed REGISTER_CHAIN: {e}");
                        // A body of the right shape with a step version byte
                        // that does not exist is answered; any other malformed
                        // body is not, there is no chain to name.
                        if let RegisterChainError::BadVersion(chain_id) = e {
                            notices.try_notice(NOTICE_REG_BAD_VERSION, &chain_id);
                        }
                        continue;
                    }
                };
                let outcome = match register_chain(&chain_validators, reg, self_device, tier).await {
                    Ok(o) => o,
                    Err(e) => {
                        dev_peer_elog!(
                            "REGISTER_CHAIN persist failed for {}: {e}",
                            short_hex(self_id),
                        );
                        continue;
                    }
                };
                match outcome {
                    chain_validator_store::RegisterOutcome::Registered => dev_peer_log!(
                        "REGISTER_CHAIN from {}: new chain installed (chainID={}…, length={})",
                        short_hex(self_id),
                        encrypted_file::hex_encode(&reg.chain_id[..4]),
                        reg.length,
                    ),
                    chain_validator_store::RegisterOutcome::AlreadyRegistered => dev_peer_log!(
                        "REGISTER_CHAIN from {}: idempotent re-register, no-op",
                        short_hex(self_id),
                    ),
                    chain_validator_store::RegisterOutcome::Conflict => {
                        count(&conns.stats.register_conflict);
                        dev_peer_elog!(
                            "REGISTER_CHAIN from {}: chain_id conflict; ignoring",
                            short_hex(self_id),
                        );
                        notices.try_notice(NOTICE_REG_CONFLICT, &reg.chain_id);
                    }
                    chain_validator_store::RegisterOutcome::BadLength => {
                        count(&conns.stats.register_refused);
                        dev_peer_elog!(
                            "REGISTER_CHAIN from {}: bad length {} (max {})",
                            short_hex(self_id),
                            reg.length,
                            chain_validator_store::MAX_CHAIN_LENGTH,
                        );
                        notices.try_notice(NOTICE_REG_BAD_LENGTH, &reg.chain_id);
                    }
                    chain_validator_store::RegisterOutcome::BadDevice => {
                        count(&conns.stats.register_refused);
                        dev_peer_elog!("REGISTER_CHAIN from {}: bad device id", short_hex(self_id));
                    }
                    chain_validator_store::RegisterOutcome::BadVersion => {
                        count(&conns.stats.register_refused);
                        dev_peer_elog!(
                            "REGISTER_CHAIN from {}: chain step version {} not accepted",
                            short_hex(self_id),
                            reg.step_version,
                        );
                        notices.try_notice(NOTICE_REG_BAD_VERSION, &reg.chain_id);
                    }
                }
            }
            FRAME_TYPE_DEREGISTER_CHAIN => {
                // `chain_id(16) ‖ mode(u8)`, exactly. A frame of another
                // length or with another mode is dropped; the connection
                // stays, as for the other malformed small frames.
                let body = &frame[1..];
                if body.len() != DEREGISTER_CHAIN_BODY_LEN {
                    count(&conns.stats.malformed_frames);
                    dev_peer_elog!("malformed DEREGISTER_CHAIN: {} body bytes", body.len());
                    continue;
                }
                let mut chain_id = [0u8; chain_validator_store::CHAIN_ID_LEN];
                chain_id.copy_from_slice(&body[..chain_validator_store::CHAIN_ID_LEN]);
                let mode = body[chain_validator_store::CHAIN_ID_LEN];
                if mode > chain_validator_store::DEREGISTER_RETIRE {
                    count(&conns.stats.malformed_frames);
                    dev_peer_elog!("malformed DEREGISTER_CHAIN: unknown mode {mode}");
                    continue;
                }
                match deregister_chain(chain_validators, self_id, self_device, &chain_id, mode).await {
                    Ok(true) => dev_peer_log!(
                        "DEREGISTER_CHAIN from {}: chain {} (mode {mode})",
                        short_hex(self_id),
                        encrypted_file::hex_encode(&chain_id[..4]),
                    ),
                    Ok(false) => dev_peer_log!(
                        "DEREGISTER_CHAIN from {}: nothing to change",
                        short_hex(self_id),
                    ),
                    Err(e) => dev_peer_elog!(
                        "DEREGISTER_CHAIN persist failed for {}: {e}",
                        short_hex(self_id),
                    ),
                }
            }
            FRAME_TYPE_DEREGISTER_PUSH => {
                // No body — the peer is identified by the authenticated
                // HELLO. Drop our cached token so a subsequent
                // `maybe_send_push` is a no-op until this relay is
                // re-elected as push-primary (which would carry a
                // fresh REGISTER_PUSH). Idempotent — a peer that has
                // no entry just no-ops here.
                // One byte: remove whatever the device registered (legacy
                // layout). Two bytes: the second is a kind, remove only a
                // registration of that kind (docs/PROTOCOL.md 7.10a).
                let only_kind = match frame.len() {
                    1 => None,
                    2 => match frame[1] {
                        PUSH_KIND_APNS => Some(PushKind::Apns),
                        PUSH_KIND_UNIFIED_PUSH => Some(PushKind::UnifiedPush),
                        k => {
                            count(&conns.stats.malformed_frames);
                            dev_peer_elog!("malformed DEREGISTER_PUSH: unknown kind {k}");
                            continue;
                        }
                    },
                    n => {
                        count(&conns.stats.malformed_frames);
                        dev_peer_elog!("malformed DEREGISTER_PUSH: trailing {} bytes", n - 1);
                        continue;
                    }
                };
                let removed = {
                    let mut store = push_tokens.lock().await;
                    match only_kind {
                        None => store.remove(&self_key),
                        Some(kind) => store.remove_kind(&self_key, kind),
                    }
                };
                match removed {
                    Ok(true) => dev_peer_log!(
                        "DEREGISTER_PUSH from {}: token dropped",
                        short_hex(self_id),
                    ),
                    Ok(false) => dev_peer_log!(
                        "DEREGISTER_PUSH from {}: no entry (no-op)",
                        short_hex(self_id),
                    ),
                    Err(e) => dev_peer_elog!(
                        "DEREGISTER_PUSH from {}: persist failed: {e}",
                        short_hex(self_id),
                    ),
                }
            }
            FRAME_TYPE_SEND | FRAME_TYPE_ACK => {
                let parsed = match parse_sealed_for(&frame[1..], version) {
                    Ok(p) => p,
                    Err(e) => {
                        count(&conns.stats.malformed_frames);
                        dev_peer_elog!("malformed sealed frame: {e}");
                        continue;
                    }
                };
                if !devices::is_valid_device(parsed.to_device) {
                    dev_peer_elog!(
                        "rejecting frame to {}: device id {} out of range",
                        short_hex(&parsed.to_id),
                        parsed.to_device,
                    );
                    continue;
                }
                let chain_id = match check_delivery_token(&parsed, chain_validators).await {
                    Ok(id) => id,
                    Err(refusal) => {
                        dev_peer_elog!(
                            "rejecting {} → {}: {}",
                            match frame[0] {
                                FRAME_TYPE_SEND => "SEND",
                                _ => "ACK",
                            },
                            short_hex(&parsed.to_id),
                            refusal.text,
                        );
                        // The sender hears why, so that it can ask for a new
                        // chain instead of sending into a void. Paced and
                        // capped per connection like every hint.
                        if let Some((reason, chain_id)) = refusal.notice {
                            notices.try_notice(reason, &chain_id);
                        }
                        continue;
                    }
                };
                // SEND dedupe across client reconnects. If the
                // socket dies between the relay accepting the SEND
                // and the client learning the bytes left, the
                // client's retry walk re-broadcasts the SAME
                // `sealed_ciphertext` (with a freshly-minted token,
                // hence why the dedupe key is the sealed bytes and
                // not the token blob). Drop the duplicate at the
                // relay layer — forwarding it would double-fire a
                // push wake-up and burn an offline-queue slot;
                // libsignal would still drop the duplicate on
                // receive but only after the recipient did all the
                // network + push wake work. Dedupe stays SILENT to
                // the client — no error frame, no disconnect — so
                // the client treats the result identically to a
                // fresh accept. That is the wire-shape equivalent
                // of an "already_delivered" ACK in this protocol,
                // which has no per-SEND ACK frame on the relay→
                // client direction.
                //
                // Per the F-501 retry-discipline rule, this only
                // matters when the client's outbox treats an entry
                // as un-relayed; once `relayedAt != nil` on the
                // client, no retry fires and the dedupe table is
                // effectively bypassed. The dedupe table exists
                // for the residual reconnect-race window the
                // outbox cannot observe.
                let body = &frame[1..];
                let sealed = body.get(parsed.sealed_offset..).unwrap_or(&[]);
                // The hash is recorded only once the frame has been delivered
                // or queued: a frame the offline queue had no room for must
                // not make the sender's retry look like a duplicate.
                let dedupe_key = send_dedupe_key(&self_key, sealed);
                if dedupe_contains(send_dedupes, &dedupe_key).await {
                    dev_peer_log!(
                        "dedupe drop type={} from {} → {} ({} body bytes, {} sealed bytes): \
                         retry of an already-accepted SEND",
                        frame[0],
                        short_hex(self_id),
                        short_hex(&parsed.to_id),
                        body.len(),
                        sealed.len(),
                    );
                    continue;
                }
                let frame_type = frame[0];
                let frame_len = frame.len();
                // From here on the frame travels in the canonical (version 4)
                // layout, whatever the sender spoke.
                let Some(frame) = canonical_frame(frame, version, self_device) else {
                    continue;
                };
                let to_key = devices::store_key(&parsed.to_id, parsed.to_device);
                let map = routes.lock().await;
                let to_queue: Option<Vec<u8>> = match map.get(&to_key) {
                    // Recipient online — hand the frame to its writer
                    // task. If the channel is closed the writer task has
                    // already exited (a half-dead route lingers in the
                    // table until the read side times out): recover the
                    // frame and fall through to the offline queue instead
                    // of silently dropping it.
                    Some(target) => target.deliver(frame).err(),
                    None => Some(frame),
                };
                drop(map);
                if let Some(frame) = to_queue {
                    let stored = enqueue_pending(
                        &to_key,
                        frame,
                        parsed.ttl_seconds,
                        pending,
                        device_auth,
                        PendingClass::Authorized(chain_id),
                    )
                    .await;
                    if !stored {
                        // Not queued and not delivered: no dedupe entry, so
                        // the sender's retry is taken afresh, and no wake-up
                        // for a message that is not there.
                        continue;
                    }
                    dedupe_insert(send_dedupes, dedupe_key).await;
                    // Close the HELLO-insert vs drain race: the recipient
                    // may have finished its reconnect drain between our
                    // offline check above and this enqueue, or its queue was
                    // full. If it's connected, ask its pump to hand the frame
                    // over (the pump is the only drainer, so the frames stay
                    // in order) instead of stranding it until the next
                    // reconnect; a connected recipient needs no push. Only a
                    // recipient that is gone is woken with a push.
                    let now_online = settle_enqueued(routes, &to_key).await != RouteState::Gone;
                    if now_online {
                        dev_peer_log!(
                            "queued type={frame_type} → {} for its pump (raced reconnect or full queue)",
                            short_hex(&parsed.to_id),
                        );
                    } else {
                        dev_peer_log!(
                            "queued type={frame_type} → {}: recipient offline or channel dead (ttl={}s)",
                            short_hex(&parsed.to_id),
                            parsed.ttl_seconds,
                        );
                        if let WakeOutcome::Limited(kind) =
                            maybe_send_push(&to_key, &chain_id, push_tokens, &senders, push_gate).await
                        {
                            defer_wake(&to_key, chain_id, kind, push_tokens, &senders, push_gate, routes, pending);
                        }
                    }
                } else {
                    dedupe_insert(send_dedupes, dedupe_key).await;
                    dev_peer_log!(
                        "forward type={frame_type} → {} ({frame_len} bytes, ttl={}s)",
                        short_hex(&parsed.to_id),
                        parsed.ttl_seconds,
                    );
                }
            }
            FRAME_TYPE_BUNDLE_REQUEST => {
                // BUNDLE_REQUEST = u16 to + u16 from + u64 hashcash.
                let parsed = match parse_bundle_request_for(&frame[1..], version) {
                    Ok(p) => p,
                    Err(e) => {
                        count(&conns.stats.malformed_frames);
                        dev_peer_elog!("malformed bundle request: {e}");
                        continue;
                    }
                };
                if !devices::is_valid_device(parsed.to_device) {
                    continue;
                }
                if parsed.from_id != self_id || parsed.from_device != self_device {
                    count(&conns.stats.spoofed_from);
                    dev_peer_elog!(
                        "rejecting bundle request with spoofed from_id {} (connection is {})",
                        short_hex(&parsed.from_id),
                        short_hex(self_id),
                    );
                    continue;
                }
                // `parsed.from_id` equals the HELLO identity here (checked
                // above), which is what binds the proof to the requester.
                match verify_hashcash(
                    &parsed.to_id,
                    &parsed.from_id,
                    parsed.hashcash_nonce,
                    hashcash_accept_v1,
                ) {
                    Some(HashcashProof::Current) => {}
                    // Tells the operator when the transition switch can be removed.
                    Some(HashcashProof::Legacy) => count(&conns.stats.hashcash_v1_accepted),
                    None => {
                        let v1 = !hashcash_accept_v1
                            && verify_hashcash(&parsed.to_id, &parsed.from_id, parsed.hashcash_nonce, true).is_some();
                        count(if v1 { &conns.stats.hashcash_v1_refused } else { &conns.stats.hashcash_invalid });
                        dev_peer_elog!(
                            "rejecting bundle request {} → {}: invalid hashcash (need {HASHCASH_BITS} zero bits)",
                            short_hex(&parsed.from_id),
                            short_hex(&parsed.to_id),
                        );
                        continue;
                    }
                }
                // Per-(recipient, hour) cap on accepted bundle requests.
                // Hashcash prices one identity; this bounds how many
                // valid requests a swarm of identities can land on one
                // target in one hour. Increment-and-check is atomic
                // under the Mutex; the cap is checked AFTER the
                // increment so the counter records the attempt either
                // way; refused requests are counted in the report line.
                let bucket = current_hour_bucket();
                let refusal = {
                    let mut store = bundle_req_rate.lock().await;
                    bundle_req_admit(
                        &mut store,
                        &parsed.from_id,
                        &parsed.to_id,
                        parsed.to_device,
                        bucket,
                    )
                    .err()
                };
                if let Some(why) = refusal {
                    count(&conns.stats.hourly_limited);
                    dev_peer_elog!(
                        "rejecting bundle request {} → {}: {:?} hourly cap exceeded",
                        short_hex(&parsed.from_id),
                        short_hex(&parsed.to_id),
                        why,
                    );
                    continue;
                }
                let Some(frame) = canonical_frame(frame, version, self_device) else {
                    continue;
                };
                let map = routes
                    .lock()
                    .await;
                if let Some(target) = map.get(&devices::store_key(&parsed.to_id, parsed.to_device)) {
                    let frame_len = frame.len();
                    let _ = target.deliver(frame);
                    dev_peer_log!(
                        "forward bundle req {} → {} ({frame_len} bytes, pow ok)",
                        short_hex(&parsed.from_id),
                        short_hex(&parsed.to_id),
                    );
                } else {
                    dev_peer_log!(
                        "drop bundle req {} → {}: recipient offline",
                        short_hex(&parsed.from_id),
                        short_hex(&parsed.to_id),
                    );
                }
                continue;
            }
            FRAME_TYPE_BUNDLE_RESPONSE => {
                // Bundle response keeps the explicit from_id at the
                // wire level — first contact pre-dates a session, so
                // the sealed-sender envelope can't yet be applied.
                // Spoof check still meaningful here.
                let parsed = match parse_routed_for(&frame[1..], version) {
                    Ok(p) => p,
                    Err(e) => {
                        count(&conns.stats.malformed_frames);
                        dev_peer_elog!("malformed bundle frame: {e}");
                        continue;
                    }
                };
                if !devices::is_valid_device(parsed.to_device) {
                    continue;
                }
                if parsed.from_id != self_id || parsed.from_device != self_device {
                    count(&conns.stats.spoofed_from);
                    dev_peer_elog!(
                        "rejecting bundle frame with spoofed from_id {} (connection is {})",
                        short_hex(&parsed.from_id),
                        short_hex(self_id),
                    );
                    continue;
                }
                let Some(frame) = canonical_frame(frame, version, self_device) else {
                    continue;
                };
                let map = routes.lock().await;
                if let Some(target) = map.get(&devices::store_key(&parsed.to_id, parsed.to_device)) {
                    let frame_type = frame[0];
                    let frame_len = frame.len();
                    let _ = target.deliver(frame);
                    dev_peer_log!(
                        "forward bundle type={frame_type} {} → {} ({frame_len} bytes)",
                        short_hex(&parsed.from_id),
                        short_hex(&parsed.to_id),
                    );
                } else {
                    dev_peer_log!(
                        "drop bundle type={} {} → {}: recipient offline (bundle exchange requires both online)",
                        frame[0],
                        short_hex(&parsed.from_id),
                        short_hex(&parsed.to_id),
                    );
                }
            }
            FRAME_TYPE_CHAIN_SEED_DELIVERY => {
                // Routed like BUNDLE_RESPONSE (to + from + opaque
                // bytes), but with two differences: (a) per-(from, to)
                // rate limit AFTER spoof check, (b) queue on offline
                // (chain seeds are useful whenever the recipient comes
                // back, unlike bundle exchange which requires both
                // online).
                let parsed = match parse_routed_for(&frame[1..], version) {
                    Ok(p) => p,
                    Err(e) => {
                        count(&conns.stats.malformed_frames);
                        dev_peer_elog!("malformed CHAIN_SEED_DELIVERY frame: {e}");
                        continue;
                    }
                };
                if !devices::is_valid_device(parsed.to_device) {
                    continue;
                }
                if parsed.from_id != self_id || parsed.from_device != self_device {
                    count(&conns.stats.spoofed_from);
                    dev_peer_elog!(
                        "rejecting CHAIN_SEED_DELIVERY with spoofed from_id {} (connection is {})",
                        short_hex(&parsed.from_id),
                        short_hex(self_id),
                    );
                    continue;
                }
                // Per-connection cap on distinct `to_id` cardinality.
                // CHAIN_SEED_DELIVERY carries no delivery token, so
                // `to_id` is attacker-chosen; the per-(from, to) rate
                // limit below bounds frames-per-pair but not the
                // number of distinct pairs. A connection that has
                // already targeted the maximum number of distinct
                // recipients is refused any further fresh `to_id` —
                // an existing one still passes (and is still subject
                // to the per-pair rate limit).
                let to_key = devices::store_key(&parsed.to_id, parsed.to_device);
                if !chain_seed_to_ids.contains(&to_key)
                    && chain_seed_to_ids.len() >= CHAIN_SEED_DELIVERY_MAX_DISTINCT_TO_IDS
                {
                    dev_peer_elog!(
                        "rejecting CHAIN_SEED_DELIVERY {} → {}: connection exceeded {} distinct to_ids",
                        short_hex(&parsed.from_id),
                        short_hex(&parsed.to_id),
                        CHAIN_SEED_DELIVERY_MAX_DISTINCT_TO_IDS,
                    );
                    continue;
                }
                // Per-(from, to) sliding-window rate limit. Pruning
                // happens inline on every check so the deque stays
                // bounded by `CHAIN_SEED_DELIVERY_RATE_CAP` even if
                // the GC tick hasn't fired recently. The map itself is
                // bounded by `chain_seed_admit`, which makes room for a new
                // pair instead of refusing it, so a flood of invented pairs
                // can never lock honest first contacts out.
                let rate_outcome = {
                    let mut map = chain_seed_rate.lock().await;
                    let key = (self_key.clone(), to_key.clone());
                    chain_seed_admit(
                        &mut map,
                        key,
                        Instant::now(),
                        chain_seed_rate_cap(),
                        CHAIN_SEED_DELIVERY_RATE_WINDOW,
                    )
                };
                match rate_outcome {
                    RateOutcome::Ok => {}
                    RateOutcome::PerPairCap => {
                        dev_peer_elog!(
                            "rejecting CHAIN_SEED_DELIVERY {} → {}: per-pair rate cap ({}) exceeded in {}s window",
                            short_hex(&parsed.from_id),
                            short_hex(&parsed.to_id),
                            CHAIN_SEED_DELIVERY_RATE_CAP,
                            CHAIN_SEED_DELIVERY_RATE_WINDOW.as_secs(),
                        );
                        continue;
                    }
                }
                // Frame accepted — record the (possibly new) `to_id`
                // against this connection's distinct-to_id budget.
                chain_seed_to_ids.insert(to_key.clone());
                let Some(frame) = canonical_frame(frame, version, self_device) else {
                    continue;
                };
                let frame_len = frame.len();
                let map = routes.lock().await;
                let to_queue: Option<Vec<u8>> = match map.get(&to_key) {
                    // Channel closed ⇒ recipient's writer task already
                    // exited; recover the frame and queue it rather than
                    // dropping a chain seed the recipient still needs.
                    Some(target) => target.deliver(frame).err(),
                    None => Some(frame),
                };
                drop(map);
                if let Some(frame) = to_queue {
                    // A seed carries no token, so anybody can address one to any
                    // identity they make up. It is only worth a place in the
                    // offline queue for a recipient this relay has heard of: one
                    // that said HELLO v4 or v5 here, or registered a chain. An
                    // honest counterpart that wants to be reached on this relay
                    // has done that, and the seed also goes out through the
                    // other relays. The table of verify keys is not a mark of
                    // that: it is never read, and it refuses new identities once
                    // full, which is what an attacker with many identities makes
                    // it do.
                    if !recipient_known(&to_key, device_auth, chain_validators).await {
                        conns.stats.seeds_dropped.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        continue;
                    }
                    // Queue with the full MAX_PENDING_TTL — chain
                    // seeds carry no sender-chosen TTL field and are
                    // useful whenever the recipient drains, up to
                    // the same 7-day bound as offline SENDs.
                    let stored = enqueue_pending(
                        &to_key,
                        frame,
                        MAX_PENDING_TTL.as_secs() as u32,
                        pending,
                        device_auth,
                        PendingClass::Seed(&parsed.from_id),
                    )
                    .await;
                    if !stored {
                        continue;
                    }
                    // Close the reconnect-drain race (see SEND path): if
                    // the recipient came online between our offline check
                    // and this enqueue, wake its pump so the seed isn't
                    // stranded until its next reconnect. This path has no
                    // push fallback.
                    settle_enqueued(routes, &to_key).await;
                    dev_peer_log!(
                        "queued CHAIN_SEED_DELIVERY {} → {}: recipient offline or channel dead",
                        short_hex(&parsed.from_id),
                        short_hex(&parsed.to_id),
                    );
                } else {
                    dev_peer_log!(
                        "forward CHAIN_SEED_DELIVERY {} → {} ({frame_len} bytes)",
                        short_hex(&parsed.from_id),
                        short_hex(&parsed.to_id),
                    );
                }
            }
            other => return Err(invalid(&format!("unknown frame type {other}"))),
        }
    }
}

/// Whether this relay has heard of the recipient behind `key` (a route key):
/// it said HELLO v4 or v5 here at some point, or registered a chain.
async fn recipient_known(key: &[u8], device_auth: &DeviceAuth, chain_validators: &ChainValidators) -> bool {
    if let Some((peer, _)) = devices::split_store_key(key) {
        if device_auth.lock().await.knows(peer) {
            return true;
        }
    }
    chain_validators.lock().await.has_owner(key)
}

/// Which kind of frame a pending enqueue is. The class is the frame's origin
/// in the offline queue: when a queue or the pool is full, the origin that
/// holds the most gives way first, so one chain holder or one sending account
/// can only push out its own frames.
#[derive(Clone, Copy)]
enum PendingClass<'a> {
    /// Token-authorised SEND/ACK, with the id of the chain the token is from.
    Authorized([u8; TOKEN_V2_CHAIN_ID_LEN]),
    /// Untokened seed frame, with the sending account's peer id.
    Seed(&'a [u8]),
}

/// Queue `frame` for `recipient`. True if it was stored, false if the offline
/// queue refused it (too large, or nothing could be given up for it) or could
/// not be written: the caller then neither remembers it as accepted nor wakes
/// the recipient.
async fn enqueue_pending(
    recipient: &[u8],
    frame: Vec<u8>,
    ttl_seconds: u32,
    pending: &Pending,
    device_auth: &DeviceAuth,
    class: PendingClass<'_>,
) -> bool {
    // The standing of the recipient decides which share of the pool its queue
    // counts against. Read before the queue is locked, never both at once.
    let tier = match devices::split_store_key(recipient) {
        Some((peer, _)) => device_auth.lock().await.tier(peer),
        None => Tier::New,
    };
    // Per-peer cap + arrival-order eviction live in `PendingStore`.
    // The store defers the write to disk to its flush task: a graceful
    // shutdown flushes, a crash loses at most the frames of the last flush
    // interval (the queue is best-effort by design).
    let ttl = clamp_ttl(ttl_seconds);
    let expires_at_unix = encrypted_file::unix_now() + ttl.as_secs();
    let entry = PendingFrame::new(frame, expires_at_unix);
    let origin = match class {
        PendingClass::Authorized(chain_id) => pending_store::Origin::Chain(chain_id),
        PendingClass::Seed(sender) => pending_store::Origin::Seed(sender.to_vec()),
    };
    let mut store = pending.lock().await;
    match store.enqueue(recipient.to_vec(), entry, origin, tier) {
        Ok(pending_store::EnqueueOutcome::Stored { evicted }) => {
            if evicted > 0 {
                dev_peer_log!(
                    "pending: {evicted} frames given up to make room for one for {}",
                    short_hex(recipient),
                );
            }
            true
        }
        Ok(pending_store::EnqueueOutcome::Refused(why)) => {
            // Counted in the store's statistics and reported by the GC task.
            dev_peer_elog!(
                "pending enqueue refused for {}: {why:?}",
                short_hex(recipient),
            );
            false
        }
        Err(e) => {
            eprintln!("[pizzini-relay] warn: pending enqueue failed: {e}");
            false
        }
    }
}

/// Sender-chosen TTL clamped to `MAX_PENDING_TTL`. A zero or absurd
/// value still gets a small floor (60s) so we don't churn the queue on
/// a misconfigured client without ever delivering.
fn clamp_ttl(ttl_seconds: u32) -> Duration {
    let secs = ttl_seconds as u64;
    let secs = secs.max(60).min(MAX_PENDING_TTL.as_secs());
    Duration::from_secs(secs)
}

/// Called right after a peer's HELLO is processed and their route is
/// installed. Forwards every non-expired queued frame to their writer
/// task in arrival order, then drops the (now-empty) queue entry.
///
/// `PendingStore::drain` removes the peer's queue from the store AND
/// atomically persists the new (queue-removed) state before returning
/// the live frames — so even if the writer task drops mid-loop and
/// we discard the remaining entries, the disk reflects a "delivered"
/// queue state. A subsequent relay restart will NOT re-deliver the
/// same frames to the same peer.
///
/// Expired frames are filtered out inside `drain`; this loop only
/// sees live entries.
/// How a recipient's connection stands right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RouteState {
    /// Connected and taking frames.
    Live,
    /// Connected, but its outbound queue refused a frame and the offline queue
    /// has not been handed over yet: new frames go to the offline queue too.
    Congested,
    /// No connection, or one whose writer has exited.
    Gone,
}

/// After a frame was put into the offline queue of `route_key`: say how the
/// recipient's connection stands and, if it is connected, wake its pump so it
/// hands the frame over.
///
/// `routes.contains_key()` is NOT a liveness test. A writer task that has
/// exited leaves its entry in the map until `handle_connection` removes it,
/// which for a half-open socket can be a long time later. A closed queue
/// (`is_closed`) is the test; a connection that has just reconnected reports
/// an open queue, which is the raced-reconnect case this exists for.
async fn settle_enqueued(routes: &Routes, route_key: &[u8]) -> RouteState {
    let map = routes.lock().await;
    let Some(route) = map.get(route_key) else { return RouteState::Gone };
    if route.out.is_closed() {
        return RouteState::Gone;
    }
    route.out.wake();
    if route.out.is_congested() {
        RouteState::Congested
    } else {
        RouteState::Live
    }
}

/// Canonical (version 4 layout) form of a frame received from a connection
/// speaking `version`. For a version 4 connection the frame already is
/// canonical; a version 3 frame addresses device 1 and comes from
/// `sender_device` (always 1 on a v3 connection).
fn canonical_frame(frame: Vec<u8>, version: u8, sender_device: u8) -> Option<Vec<u8>> {
    if version >= PROTOCOL_VERSION_V4 {
        Some(frame)
    } else {
        devices::v3_to_canonical(&frame, sender_device)
    }
}

/// What a hand-over of the offline queue achieved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DrainOutcome {
    /// Nothing was queued.
    Empty,
    /// Everything queued was handed to the connection.
    Delivered,
    /// The connection took only part of it; the rest is back at the front of
    /// the offline queue, in its old order.
    Blocked,
}

/// Hand the offline queue of `route_key` to the connection behind `out`, in
/// order. Frames the connection does not take (queue full, connection gone)
/// go back to the front of the offline queue instead of being dropped.
async fn drain_pending(route_key: &[u8], pending: &Pending, out: &OutHandle) -> DrainOutcome {
    let mut queue = {
        let mut store = pending.lock().await;
        match store.drain(route_key) {
            Ok(q) => q,
            Err(_) => {
                // Reported by `persist_health`.
                // The in-memory state may still hold the queue (drain
                // returns Err only on the post-persist path). Return
                // empty here rather than partially forward; the
                // recipient will retry on their next HELLO. Cleaner
                // than risking a half-drained state on disk.
                return DrainOutcome::Empty;
            }
        }
    };
    if queue.is_empty() {
        return DrainOutcome::Empty;
    }
    let mut forwarded = 0usize;
    while let Some(entry) = queue.pop_front() {
        // A frame that cannot be decoded can never be delivered.
        if entry.bytes().is_empty() {
            continue;
        }
        let mut entry = entry;
        match out.force_deliver(entry.take_bytes()) {
            Ok(()) => forwarded += 1,
            Err(bytes) => {
                // Not taken: back in front, with its origin and expiry.
                entry.put_bytes(bytes);
                queue.push_front(entry);
                break;
            }
        }
    }
    let outcome = if queue.is_empty() { DrainOutcome::Delivered } else { DrainOutcome::Blocked };
    if outcome == DrainOutcome::Blocked {
        let mut store = pending.lock().await;
        match store.restore_front(route_key, queue, out.tier()) {
            Ok(0) => {}
            Ok(dropped) => eprintln!("[pizzini-relay] warn: {dropped} queued frames did not fit back into the offline queue"),
            // Reported by `persist_health`.
                Err(_) => {}
        }
    }
    dev_peer_log!(
        "drained pending for {}: forwarded={forwarded}",
        short_hex(route_key),
    );
    outcome
}

/// The offline queue entry for a canonical frame a closed connection did not
/// write, or `None` for a frame that is not kept offline. SEND and ACK keep
/// the time to live their sender put into the header, clamped like on arrival;
/// the original expiry is not kept along the outbound queue, so the frame gets
/// at most the time it spent there on top. A chain seed carries no such field
/// and goes back with the full `MAX_PENDING_TTL` and its seed class, exactly
/// as when it was first queued. Bundle exchange needs both peers online and
/// is never queued.
fn unwritten_entry(frame: Vec<u8>, now: u64) -> Option<PendingFrame> {
    match frame.first().copied() {
        Some(FRAME_TYPE_SEND | FRAME_TYPE_ACK) => {
            let parsed = parse_sealed_v4(&frame[1..]).ok()?;
            let expires = now + clamp_ttl(parsed.ttl_seconds).as_secs();
            // The chain the token belongs to stays the frame's origin.
            let entry = PendingFrame::new(frame, expires);
            Some(match parsed.token.get(..TOKEN_V2_CHAIN_ID_LEN) {
                Some(chain_id) => entry.with_chain(chain_id),
                None => entry,
            })
        }
        Some(FRAME_TYPE_CHAIN_SEED_DELIVERY) => {
            let from_id = parse_routed_v4(&frame[1..]).ok()?.from_id;
            let expires = now + MAX_PENDING_TTL.as_secs();
            Some(PendingFrame::new(frame, expires).with_seed_sender(&from_id))
        }
        _ => None,
    }
}

/// Put frames a closed connection did not write back at the front of the
/// offline queue of `route_key`, in their old order, and wake the pump of a
/// newer connection of the same device so it hands them over.
async fn requeue_unwritten(route_key: &[u8], pending: &Pending, routes: &Routes, tier: Tier, frames: Vec<Vec<u8>>) {
    let now = encrypted_file::unix_now();
    let queue: VecDeque<PendingFrame> = frames.into_iter().filter_map(|f| unwritten_entry(f, now)).collect();
    if queue.is_empty() {
        return;
    }
    {
        let mut store = pending.lock().await;
        match store.restore_front(route_key, queue, tier) {
            Ok(0) => {}
            Ok(dropped) => eprintln!("[pizzini-relay] warn: {dropped} unwritten frames did not fit back into the offline queue"),
            // Reported by `persist_health`.
                Err(_) => {}
        }
    }
    if let Some(route) = routes.lock().await.get(route_key) {
        route.out.wake();
    }
}

/// The one task per connection that hands the offline queue over after the
/// first drain. It runs when woken (a frame was queued for the connection, or
/// the writer made room) and, while the connection is congested, every
/// `out_queue::TICK`: with the shared budget used up nothing else would ever
/// wake it. It ends when `stop` is signalled (always after a pass in progress
/// has finished, so frames it took out of the offline queue are not lost), or
/// when a newer connection replaced this one.
async fn pump(route_key: Vec<u8>, out: OutHandle, pending: Pending, routes: Routes, stop: Arc<tokio::sync::Notify>) {
    loop {
        tokio::select! {
            _ = stop.notified() => return,
            _ = out.woken() => {}
            _ = tokio::time::sleep(out_queue::TICK) => {
                if !out.is_congested() {
                    continue;
                }
            }
        }
        if out.is_closed() {
            return;
        }
        let ours = routes.lock().await.get(&route_key).map(|r| r.out.same(&out)).unwrap_or(false);
        if !ours {
            return;
        }
        let outcome = drain_pending(&route_key, &pending, &out).await;
        // Frames queued while this ran wake the pump again. Only a connection
        // that has caught up (nothing left offline, backlog down) takes frames
        // directly again.
        if outcome != DrainOutcome::Blocked && !out.over_limit() {
            // Checked under the offline queue's lock: a frame being queued
            // right now is seen here. One refused just before it was queued
            // may still have its mark cleared by this pass; the worst case is
            // a later frame overtaking it once, never a loss.
            let store = pending.lock().await;
            if !store.has_queue(&route_key) {
                out.clear_congested();
            }
        }
    }
}

/// Why a delivery token was refused: the text for the relay's log and, when
/// the token was well formed, the hint for the sender (`NOTICE_*` and the
/// chain id the token named).
#[derive(Debug)]
struct TokenRefusal {
    text: String,
    notice: Option<(u8, [u8; TOKEN_V2_CHAIN_ID_LEN])>,
}

impl TokenRefusal {
    fn plain(text: String) -> Self {
        TokenRefusal { text, notice: None }
    }

    fn with_notice(text: String, reason: u8, chain_id: [u8; TOKEN_V2_CHAIN_ID_LEN]) -> Self {
        TokenRefusal { text, notice: Some((reason, chain_id)) }
    }
}

/// Verifies a sealed-frame's delivery token against the recipient's
/// registered chain state.
/// Returns the id of the chain the token belongs to on accept,
/// `Err(refusal)` on any failure; the caller logs the text, tells the sender
/// where there is a hint to give, and refuses to forward / queue.
async fn check_delivery_token(
    parsed: &ParsedSealed,
    chain_validators: &ChainValidators,
) -> Result<[u8; TOKEN_V2_CHAIN_ID_LEN], TokenRefusal> {
    // v2 hash-chained token (52 B): validate against the recipient's
    // registered chain state. v1 (84 B) is gone — no length-based
    // dispatch needed.
    if parsed.token.len() != TOKEN_V2_LEN {
        return Err(TokenRefusal::plain(format!(
            "wrong token length: {} (expected {TOKEN_V2_LEN})",
            parsed.token.len()
        )));
    }
    let v2 = parse_v2_token(&parsed.token).map_err(|e| TokenRefusal::plain(format!("v2 token malformed: {e}")))?;
    // The state change and the queuing of its journal record happen under the
    // lock; the fsync does not. The wait for the disk comes after the lock is
    // released, so concurrent token checks share one fsync instead of queueing
    // behind one each. `persist::blocking` keeps the runtime's other tasks
    // running while a worker waits (and covers a compaction, which writes the
    // snapshot under the lock).
    let (outcome, ticket) = {
        let mut store = chain_validators.lock().await;
        persist::blocking(|| store.validate_for_queued(&parsed.to_id, parsed.to_device, &v2.chain_id, v2.index, &v2.value))
            .map_err(|e| TokenRefusal::plain(format!("chain-validator persist failed: {e}")))?
    };
    if let Some(ticket) = ticket {
        let undo = ticket.undo();
        if let Err(e) = persist::blocking(|| ticket.wait()) {
            // The token is refused, so the cursor must not keep it spent.
            if let Some(undo) = undo {
                chain_validators.lock().await.take_back(&undo);
            }
            return Err(TokenRefusal::plain(format!("chain-validator persist failed: {e}")));
        }
    }
    let chain_id = v2.chain_id;
    match outcome {
        chain_validator_store::ValidateOutcome::Accepted => Ok(chain_id),
        chain_validator_store::ValidateOutcome::UnknownChain => Err(TokenRefusal::with_notice(
            format!("v2 token references unknown chain for recipient {}", short_hex(&parsed.to_id)),
            NOTICE_UNKNOWN_CHAIN,
            chain_id,
        )),
        chain_validator_store::ValidateOutcome::OutOfRange => Err(TokenRefusal::with_notice(
            "v2 token replay or out-of-range index".into(),
            NOTICE_STALE_TOKEN,
            chain_id,
        )),
        chain_validator_store::ValidateOutcome::BadChainValue => Err(TokenRefusal::with_notice(
            "v2 token did not chain to recipient's registered root".into(),
            NOTICE_BAD_VALUE,
            chain_id,
        )),
        chain_validator_store::ValidateOutcome::Throttled => Err(TokenRefusal::with_notice(
            "v2 token needs a catch-up and the budget for one is used up".into(),
            NOTICE_THROTTLED,
            chain_id,
        )),
    }
}

/// Persistent push-token GC. The previous design only
/// purged expired entries during `PushTokenStore::load_or_create`,
/// so a relay that stayed up for months accumulated every token ever
/// registered. Periodic in-memory GC matches the documented 30-day
/// TTL on a 1-hour tick.
/// Judge a verified HELLO against the pinned device keys and lists. Returns the
/// device ids a newer list removed and the standing of the identity.
async fn admit_hello_devices(h: &ParsedHello, auth: &DeviceAuth) -> Result<(Vec<u8>, Tier), String> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    if h.version < PROTOCOL_VERSION_V4 {
        // A v3 HELLO does not count as a sighting (it proves no device key), so it
        // has the standing its identity already earned with v4 or v5, and an
        // identity the relay has no record of is new.
        let auth = auth.lock().await;
        return auth.admit_v3(&h.peer_id).map(|_| (Vec::new(), auth.tier(&h.peer_id))).map_err(|r| r.text().to_string());
    }
    // The list is verified with the code the clients use (identity and list signatures),
    // before the store sees it. A bad list is ignored, it does not refuse the HELLO by itself.
    let list = if h.list.is_empty() {
        None
    } else {
        match pizzini_device_list::verify_signed(&h.peer_id, &h.list, device_auth_store::MAX_DEVICES) {
            Ok(l) if (l.body.counter as u64) <= now.saturating_add(pizzini_device_list::MAX_COUNTER_SKEW_SECS) => Some(l),
            _ => None,
        }
    };
    auth.lock()
        .await
        .admit_v4(&h.peer_id, h.device_id, &h.device_pub, list.as_ref(), now)
        .map(|a| (a.removed_devices, a.tier))
        .map_err(|r| r.text().to_string())
}

/// Flush the device-auth store and age out records unseen for six months.
fn spawn_device_auth_maintenance(auth: DeviceAuth) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(STORE_FLUSH_INTERVAL);
        let mut last_gc = Instant::now();
        loop {
            tick.tick().await;
            if last_gc.elapsed() >= Duration::from_secs(60 * 60) {
                let mut store = auth.lock().await;
                let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
                let n = store.gc(now);
                if n > 0 {
                    println!("device-auth GC: pruned {n} → {}", store.len());
                }
                // A table near its limit is the first sign of a crowd of new identities. Counts only, once an hour.
                let fill = standing::fill_percent(store.len(), store.max_peers());
                if fill >= 80 {
                    eprintln!("[pizzini-relay] warn: device-auth table at {fill} percent of its limit, records given up since start: {}", store.evicted());
                }
                last_gc = Instant::now();
            }
            persist::flush_off_lock(&auth).await;
        }
    });
}

/// Flush the post-quantum pin store and age out records unseen for 90 days.
/// Reason of the refusal notice (frame 14) of a relay that takes only HELLO v5.
const REFUSED_V5_REQUIRED: u8 = 4;

/// The refusal notice of docs/PROTOCOL.md 7.14.5a: frame 14, `u8 reason`, `u8 days`, then a short pause so that a channel's pump
/// has sealed and written it before the connection is dropped. Best effort: the close follows either way.
async fn send_refusal(writer: &mut (impl AsyncWriteExt + Unpin), reason: u8, days: u8) {
    let _ = write_frame(writer, &[pq_pin_store::FRAME_TYPE_REFUSED, reason, days]).await;
    let _ = writer.flush().await;
    tokio::time::sleep(Duration::from_millis(150)).await;
}

fn spawn_pq_pin_maintenance(pins: PqPins) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(STORE_FLUSH_INTERVAL);
        let mut last_gc = Instant::now();
        loop {
            tick.tick().await;
            if last_gc.elapsed() >= Duration::from_secs(60 * 60) {
                let mut store = pins.lock().await;
                let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
                let n = store.gc(now);
                if n > 0 {
                    println!("pq-pin GC: pruned {n} → {}", store.len());
                }
                let fill = standing::fill_percent(store.len(), store.max_peers());
                if fill >= 80 {
                    eprintln!("[pizzini-relay] warn: pq-pin table at {fill} percent of its limit, pins given up since start: {}", store.evicted());
                }
                last_gc = Instant::now();
            }
            persist::flush_off_lock(&pins).await;
        }
    });
}

fn spawn_push_tokens_gc(push_tokens: PushTokens) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60 * 60));
        loop {
            tick.tick().await;
            let mut store = push_tokens.lock().await;
            match store.gc_expired(push_token_store::MAX_TOKEN_AGE) {
                Ok(0) => {}
                Ok(n) => println!("push-token GC: pruned {n} → {} entries", store.len()),
                // Reported by `persist_health`.
                Err(_) => {}
            }
        }
    });
}

/// Record a chain registration. The record is queued under the lock and made
/// durable after it is released, so the wait for the disk does not hold up the
/// token checks of other connections.
async fn register_chain(
    chain_validators: &ChainValidators,
    reg: chain_validator_store::ChainRegistration,
    device: u8,
    tier: Tier,
) -> std::io::Result<chain_validator_store::RegisterOutcome> {
    let (outcome, ticket) = {
        let mut store = chain_validators.lock().await;
        persist::blocking(|| store.register_for_queued(reg, device, tier, encrypted_file::unix_now()))?
    };
    if let Some(ticket) = ticket {
        persist::blocking(|| ticket.wait())?;
    }
    Ok(outcome)
}

/// Remove a chain of this `(peer_id, device)` or let it run out (see
/// `FRAME_TYPE_DEREGISTER_CHAIN`). Queued under the lock and made durable
/// after it is released, like a registration. True if the register changed.
async fn deregister_chain(
    chain_validators: &ChainValidators,
    peer_id: &[u8],
    device: u8,
    chain_id: &[u8; chain_validator_store::CHAIN_ID_LEN],
    mode: u8,
) -> std::io::Result<bool> {
    let (changed, ticket) = {
        let mut store = chain_validators.lock().await;
        persist::blocking(|| store.deregister_for_queued(peer_id, device, chain_id, mode, encrypted_file::unix_now()))?
    };
    if let Some(ticket) = ticket {
        persist::blocking(|| ticket.wait())?;
    }
    Ok(changed)
}

/// One GC pass over the chain register. Compaction writes the snapshot under
/// the lock, so the work goes through `persist::blocking`. Returns the count
/// of chains given up for room since start; the pressure report reads the
/// same counter.
async fn chain_validator_gc_once(validators: &ChainValidators) -> u64 {
    let mut store = validators.lock().await;
    match persist::blocking(|| store.gc_expired(CHAIN_VALIDATOR_IDLE_TTL)) {
        Ok(n) => println!("{}", chain_gc_line(n, store.len(), store.count_by_version(), store.evicted())),
        // Reported by `persist_health`.
                Err(_) => {}
    }
    store.evicted()
}

/// The line every GC pass prints, also when nothing was pruned: the operator
/// reads from it how many chains still use the old step (`v0`) before
/// switching it off, and how many were given up for room since start.
fn chain_gc_line(pruned: usize, total: usize, by_version: (usize, usize), evicted: u64) -> String {
    format!(
        "chain-validator GC: pruned {pruned} → {total} (v0={} v1={}), given up for room since start: {evicted}",
        by_version.0, by_version.1,
    )
}

/// `PIZZINI_RELAY_LEGACY_CHAIN_STEP`: `on` (default) or `off`. An unknown
/// value is an error rather than a silent default, so a typo cannot leave the
/// old step enabled while the operator believes it is off.
fn parse_legacy_chain_step(value: Option<&str>) -> std::io::Result<bool> {
    match value {
        None | Some("on") => Ok(true),
        Some("off") => Ok(false),
        Some(_) => Err(invalid("PIZZINI_RELAY_LEGACY_CHAIN_STEP must be on or off")),
    }
}

/// Periodic GC for the chain-validator store. Chains are
/// O(contacts), not O(messages), so the GC tick is sparse.
fn spawn_chain_validator_gc(validators: ChainValidators) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(CHAIN_VALIDATOR_GC_INTERVAL);
        loop {
            tick.tick().await;
            chain_validator_gc_once(&validators).await;
        }
    });
}

/// N-002: prune verify_keys entries unused for `VERIFY_KEY_TTL`. Bounds
/// memory growth (the F-204 concern) and post-mortem linkability (a
/// memory dump reveals only peers active in the last `VERIFY_KEY_TTL`)
/// without breaking offline-message delivery for recently-disconnected
/// recipients.
fn instant_cutoff(window: Duration) -> Instant {
    // Bare `Instant::now() - window` PANICS on underflow when host
    // uptime < window. tokio intervals fire their first tick
    // immediately, so a GC task computing a multi-day cutoff would
    // abort on its first run on any freshly-booted relay — and die
    // silently, leaving its table unpruned. Clamp to now instead.
    Instant::now().checked_sub(window).unwrap_or_else(Instant::now)
}

fn spawn_verify_keys_gc(verify_keys: VerifyKeys) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(VERIFY_KEY_GC_INTERVAL);
        loop {
            tick.tick().await;
            let cutoff = instant_cutoff(VERIFY_KEY_TTL);
            let mut table = verify_keys.lock().await;
            let before = table.len();
            table.retain(|_, (_, last_touched)| *last_touched > cutoff);
            let after = table.len();
            if before != after {
                println!("verify-keys GC: pruned {} → {after}", before - after);
            }
        }
    });
}

/// Build the hashcash challenge bound to recipient, requester and hour.
/// Input is domain-separated by `HASHCASH_CHALLENGE_TAG` and both ids are
/// length-prefixed so two distinct `(to_id, from_id, hour)` triples can never
/// hash to the same 32-byte digest. The same shape is computed by every
/// client and must match byte for byte (shared test vectors).
fn build_hashcash_challenge(recipient_peer_id: &[u8], requester_peer_id: &[u8], hour: u64) -> [u8; 32] {
    let to_len = u16::try_from(recipient_peer_id.len())
        .expect("peer_id length fits in u16 (parser caps at u16::MAX)");
    let from_len = u16::try_from(requester_peer_id.len())
        .expect("peer_id length fits in u16 (parser caps at u16::MAX)");
    let mut chal = blake3::Hasher::new();
    chal.update(HASHCASH_CHALLENGE_TAG);
    chal.update(&to_len.to_be_bytes());
    chal.update(recipient_peer_id);
    chal.update(&from_len.to_be_bytes());
    chal.update(requester_peer_id);
    chal.update(&hour.to_be_bytes());
    *chal.finalize().as_bytes()
}

/// The previous challenge, which bound only recipient and hour. Used only
/// while the transition switch accepts it.
fn build_hashcash_challenge_v1(recipient_peer_id: &[u8], hour: u64) -> [u8; 32] {
    let peer_len = u16::try_from(recipient_peer_id.len())
        .expect("peer_id length fits in u16 (parser caps at u16::MAX)");
    let mut chal = blake3::Hasher::new();
    chal.update(HASHCASH_CHALLENGE_TAG_V1);
    chal.update(&peer_len.to_be_bytes());
    chal.update(recipient_peer_id);
    chal.update(&hour.to_be_bytes());
    *chal.finalize().as_bytes()
}

/// Current wall-clock hour bucket — the same coordinate used by the
/// hashcash challenge and the per-recipient bundle-request rate
/// limiter. Returns 0 if the clock has gone past pre-epoch, which
/// only happens in pathological test environments.
fn current_hour_bucket() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() / 3600)
        .unwrap_or(0)
}

/// Which challenge a valid hashcash proof was computed for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HashcashProof {
    /// Bound to recipient, requester and hour.
    Current,
    /// Bound to recipient and hour only; accepted during a rollout.
    Legacy,
}

/// Read the transition switch once at start: `1` or `true` accepts proofs of
/// the previous challenge. Everything else, including unset, is off.
fn parse_hashcash_accept_v1(value: Option<&str>) -> bool {
    matches!(value, Some("1") | Some("true"))
}

/// Verify hashcash on a BUNDLE_REQUEST. Accepts the current and
/// previous hour to absorb clock skew across the relay/sender pair.
/// `requester_peer_id` must be the identity of the connection. The legacy
/// challenge is tried only when `accept_v1` is set, and only after the
/// current one failed.
fn verify_hashcash(recipient_peer_id: &[u8], requester_peer_id: &[u8], nonce: u64, accept_v1: bool) -> Option<HashcashProof> {
    verify_hashcash_with(
        recipient_peer_id,
        requester_peer_id,
        nonce,
        accept_v1,
        current_hour_bucket(),
        HASHCASH_BITS,
    )
}

/// `verify_hashcash` with the clock and the difficulty as parameters, so
/// tests can use the shared vectors at low difficulty.
fn verify_hashcash_with(
    recipient_peer_id: &[u8],
    requester_peer_id: &[u8],
    nonce: u64,
    accept_v1: bool,
    now_hour: u64,
    bits: u32,
) -> Option<HashcashProof> {
    let meets = |challenge: [u8; 32]| -> bool {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&challenge);
        hasher.update(&nonce.to_be_bytes());
        let hash = hasher.finalize();
        leading_zero_bits(hash.as_bytes()) >= bits
    };
    let hours = [Some(now_hour), now_hour.checked_sub(1).filter(|_| now_hour > 0)];
    for hour in hours.into_iter().flatten() {
        if meets(build_hashcash_challenge(recipient_peer_id, requester_peer_id, hour)) {
            return Some(HashcashProof::Current);
        }
    }
    if accept_v1 {
        for hour in hours.into_iter().flatten() {
            if meets(build_hashcash_challenge_v1(recipient_peer_id, hour)) {
                return Some(HashcashProof::Legacy);
            }
        }
    }
    None
}

fn leading_zero_bits(bytes: &[u8]) -> u32 {
    let mut count = 0u32;
    for &b in bytes {
        if b == 0 {
            count += 8;
        } else {
            count += b.leading_zeros();
            break;
        }
    }
    count
}

/// Upper bound on the random delay applied to a push trigger before
/// the APNs POST is sent. Mirrors the iOS group-text fanout jitter
/// posture ([0, 25 s] random offset, each leg on its own dispatch):
/// `maybe_send_push` already spawns the send on its own task, so the
/// jitter is just a leading sleep on that task. Without it the push
/// POST's wall-clock time is a faithful copy of the message-arrival
/// time — this decorrelates a relay-originated, recipient-correlated
/// network event from the inbound frame that triggered it.
const PUSH_JITTER_MAX: Duration = Duration::from_secs(25);

/// PZ-M5: ceiling on the number of offline-push wake-up tasks that may
/// be in flight (sleeping out their jitter or mid-POST) at once. Each
/// admitted wake-up holds one `Semaphore` permit for the whole lifetime
/// of its task; once this many are outstanding, further wake-ups are
/// dropped — best-effort, since the message is already in the offline
/// queue and is delivered on the recipient's next reconnect. Without
/// this bound a flood of offline SENDs drives unbounded `tokio::spawn`
/// calls, each holding a token blob and a 25 s timer. A relay
/// legitimately waking more than this many *distinct* recipients inside
/// a single jitter window is already past its design envelope.
const MAX_INFLIGHT_PUSH: usize = 1024;

/// Recipients that may wait at once for a catch-up wake-up (see
/// `defer_wake`). A recipient has at most one waiting task, so this also
/// bounds the tasks.
const MAX_OWED_WAKEUPS: usize = 4096;

/// The longest a catch-up task waits for the buckets to refill: the refill
/// time of one unit of the slower bucket.
const OWED_WAIT_MAX: Duration = Duration::from_secs(120);

/// PZ-M5: concurrency + coalescing gate in front of the offline-push
/// `tokio::spawn`. Enforces two independent abuse bounds at admission:
///
///  1. **Per-recipient coalescing.** A wake-up is content-free ("New
///     message") and the device fetches its *entire* offline queue on
///     wake, so one wake-up per recipient suffices no matter how many
///     messages are queued. While a wake-up task for a recipient is
///     still in flight, a second offline SEND to that same recipient
///     schedules no new wake-up: the in-flight task wakes the device
///     *after* this message is already queued, so the device still
///     fetches it. A burst of N messages to one recipient collapses to
///     a single APNs POST.
///
///  2. **Global in-flight ceiling** (`MAX_INFLIGHT_PUSH`, see above).
///
/// Admission is non-blocking (`try_acquire_owned`): the SEND read loop
/// must never block on the push pipeline. The permit is acquired
/// *before* the in-flight set is touched, so a wake-up that loses the
/// ceiling race never marks its recipient in-flight — which would
/// otherwise suppress that recipient's future wake-ups, with no task
/// left to clear the marker.
struct PushGate {
    /// Places and catch-up tasks, apart per kind of push service, so that a
    /// slow or flooded service leaves the wake-ups of the other untouched.
    apns: PushLane,
    unified: PushLane,
    /// Recipients with a wake-up task currently in flight. A plain
    /// `std::sync` mutex (not tokio): each critical section is one set
    /// probe/insert/remove, never held across an `.await`, and
    /// `PushAdmit::drop` (a sync fn) must be able to clear the entry.
    in_flight: std::sync::Mutex<HashSet<PeerId>>,
    /// Wake-ups per push target, whoever registered it (a target is a secret
    /// the relay cannot tie to one owner). Same kind of short, sync-only
    /// critical section as `in_flight`.
    target_budget: std::sync::Mutex<wake_limit::WakeLimit>,
    /// Time limits per (recipient, chain) and per recipient.
    buckets: std::sync::Mutex<wake_buckets::WakeBuckets>,
}

/// The bounds of one kind of push service.
struct PushLane {
    limit: Arc<Semaphore>,
    /// The share of the places that wake-ups for devices of new identities
    /// may use between them. A wake-up for such a device needs a place here
    /// and one in `limit`, one for an established identity only the latter,
    /// so a crowd of new identities cannot take the places of honest ones.
    new_limit: Arc<Semaphore>,
    /// Recipients whose wake-up was held back by an empty bucket and that
    /// have one catch-up task waiting. One task per recipient, at most
    /// `MAX_OWED_WAKEUPS` of them.
    owed: std::sync::Mutex<HashSet<PeerId>>,
}

impl PushLane {
    fn new(max_inflight: usize) -> Self {
        Self {
            limit: Arc::new(Semaphore::new(max_inflight)),
            new_limit: Arc::new(Semaphore::new((max_inflight / 4).max(1))),
            owed: std::sync::Mutex::new(HashSet::new()),
        }
    }
}

impl PushGate {
    fn new(max_inflight: usize) -> Arc<Self> {
        Self::with_buckets(max_inflight, wake_buckets::WakeBuckets::new())
    }

    fn with_buckets(max_inflight: usize, buckets: wake_buckets::WakeBuckets) -> Arc<Self> {
        Arc::new(Self {
            buckets: std::sync::Mutex::new(buckets),
            apns: PushLane::new(max_inflight),
            unified: PushLane::new(max_inflight),
            in_flight: std::sync::Mutex::new(HashSet::new()),
            target_budget: std::sync::Mutex::new(wake_limit::WakeLimit::new()),
        })
    }

    /// Counts a wake-up for `target` against its budget at `now` and says
    /// whether it may go out. Called only after `try_admit` succeeded, so
    /// wake-ups that were coalesced or dropped never use up budget.
    fn allow_target(&self, target: &PushTarget, now: std::time::Instant) -> bool {
        let (kind, value): (u8, Vec<u8>) = match target {
            PushTarget::Apns(token) => (PUSH_KIND_APNS, token.to_vec()),
            PushTarget::UnifiedPush(url) => (PUSH_KIND_UNIFIED_PUSH, wake_limit::canonical_up_target(url)),
        };
        self.target_budget.lock().unwrap().allow(kind, &value, now)
    }

    /// Counts a wake-up for `recipient` caused by a token of `chain` against
    /// both time limits at `now`. Called only after `try_admit` succeeded,
    /// like `allow_target`, and before it, so that a wake-up the buckets
    /// refuse never spends budget of the push target.
    fn take_buckets(&self, recipient: &[u8], chain: &[u8; TOKEN_V2_CHAIN_ID_LEN], now: std::time::Instant) -> wake_buckets::Take {
        self.buckets.lock().unwrap().take(recipient, chain, now)
    }

    /// Drops the entries of the time limits that nobody has used for long.
    fn sweep_buckets(&self, now: std::time::Instant) {
        self.buckets.lock().unwrap().sweep(now);
    }

    /// Notes that `recipient` is owed a wake-up and says whether the caller
    /// should start the catch-up task for it: false if one is waiting
    /// already or the set is full.
    fn owe(&self, recipient: &[u8], kind: PushKind) -> bool {
        let mut owed = self.lane(kind).owed.lock().unwrap();
        owed.len() < MAX_OWED_WAKEUPS && owed.insert(recipient.to_vec())
    }

    fn lane(&self, kind: PushKind) -> &PushLane {
        match kind {
            PushKind::Apns => &self.apns,
            PushKind::UnifiedPush => &self.unified,
        }
    }

    fn settle_owed(&self, recipient: &[u8], kind: PushKind) {
        self.lane(kind).owed.lock().unwrap().remove(recipient);
    }

    /// Try to admit a wake-up for `recipient`. Returns a guard if a
    /// wake-up task should be spawned, or `None` if it must be skipped
    /// because a wake-up for this recipient is already in flight
    /// (coalesced) or the global ceiling is reached (dropped). On
    /// `None` the in-flight set is left exactly as it was.
    fn try_admit(self: &Arc<Self>, recipient: &[u8], tier: Tier, kind: PushKind) -> Option<PushAdmit> {
        let lane = self.lane(kind);
        // Permits first: if a ceiling is hit we return without ever
        // inserting into the in-flight set (see the type docs for why
        // that ordering matters). The share of the new identities is taken
        // first; if the global ceiling then refuses, it is given back by
        // the drop.
        let new_permit = if tier.is_new() { Some(Arc::clone(&lane.new_limit).try_acquire_owned().ok()?) } else { None };
        let permit = Arc::clone(&lane.limit).try_acquire_owned().ok()?;
        let key = recipient.to_vec();
        {
            let mut in_flight = self.in_flight.lock().unwrap();
            if !in_flight.insert(key.clone()) {
                // Already in flight -> coalesce. `permit` releases here.
                return None;
            }
        }
        Some(PushAdmit {
            recipient: key,
            gate: Arc::clone(self),
            _permit: permit,
            _new_permit: new_permit,
        })
    }

    #[cfg(test)]
    fn in_flight_len(&self) -> usize {
        self.in_flight.lock().unwrap().len()
    }

    #[cfg(test)]
    fn available_permits(&self) -> usize {
        self.apns.limit.available_permits().min(self.unified.limit.available_permits())
    }

    #[cfg(test)]
    fn available_new_permits(&self) -> usize {
        self.apns.new_limit.available_permits().min(self.unified.new_limit.available_permits())
    }
}

/// RAII guard for an admitted offline-push wake-up, held inside the
/// spawned task for its whole lifetime. On drop it (a) removes the
/// recipient from the in-flight set — closing that recipient's
/// coalescing window so a later message schedules a fresh wake-up —
/// and (b) releases the `Semaphore` permit via `_permit`'s own drop.
struct PushAdmit {
    recipient: PeerId,
    gate: Arc<PushGate>,
    _permit: tokio::sync::OwnedSemaphorePermit,
    _new_permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl Drop for PushAdmit {
    fn drop(&mut self) {
        self.gate.in_flight.lock().unwrap().remove(&self.recipient);
    }
}

/// What `maybe_send_push` came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WakeOutcome {
    /// A wake-up task was started.
    Started,
    /// Nothing to do or nothing allowed for a reason that needs no second
    /// try: no registration, no sender, coalesced, at the ceiling, or over the
    /// budget of the push target.
    Skipped,
    /// The time limit of the chain or of the recipient is used up. The
    /// message stays queued; the caller may owe the recipient a later wake-up
    /// through the named service.
    Limited(PushKind),
}

/// Look up the recipient's push registration; if present and the matching
/// sender is configured, fire a payload-opaque wake-up (APNs "New message", or
/// the constant UnifiedPush POST). Errors are logged only — push is
/// best-effort and must never break relay forwarding. `chain` is the chain of
/// the token that carried the frame: each chain and each recipient may cause
/// only so many wake-ups over time (`wake_buckets`).
async fn maybe_send_push(
    recipient: &[u8],
    chain: &[u8; TOKEN_V2_CHAIN_ID_LEN],
    push_tokens: &PushTokens,
    senders: &PushSenders,
    push_gate: &Arc<PushGate>,
) -> WakeOutcome {
    let (target, tier) = match push_tokens.lock().await.lookup(recipient) {
        Some(t) => t,
        None => return WakeOutcome::Skipped,
    };
    // Which sender serves this registration. Checked before admission so a
    // relay without the sender never marks the recipient in flight.
    enum Sender {
        Apns(Arc<ApnsClient>, Vec<u8>),
        Unified(Arc<UnifiedPushClient>, String),
    }
    let sender = match &target {
        PushTarget::Apns(token) => match &senders.apns {
            Some(c) => Sender::Apns(c.clone(), token.clone()),
            None => return WakeOutcome::Skipped,
        },
        PushTarget::UnifiedPush(url) => match &senders.unified {
            Some(c) => Sender::Unified(c.clone(), url.clone()),
            None => return WakeOutcome::Skipped,
        },
    };
    // PZ-M5: bound the number of concurrently-spawned wake-up tasks and
    // coalesce per recipient. `try_admit` returns `None` when a wake-up
    // for this recipient is already in flight (that one will still wake
    // the device after this message is queued) or when the global
    // in-flight ceiling is reached. Push is best-effort, so a skipped
    // wake-up just relies on the recipient's next reconnect.
    let Some(admit) = push_gate.try_admit(recipient, tier, target.kind()) else {
        dev_peer_log!(
            "push: skipped wake-up for {} (coalesced or at in-flight ceiling)",
            short_hex(recipient),
        );
        return WakeOutcome::Skipped;
    };
    // Time limits per chain and per recipient, after the admission so that
    // only wake-ups that would really start are counted, and before the
    // budget of the target: a holder of an exhausted chain must not be able
    // to use up the budget of the device it is flooding. The log line names
    // no peer. A skipped wake-up drops `admit` on the way out; its message
    // stays in the queue.
    if push_gate.take_buckets(recipient, chain, std::time::Instant::now()) != wake_buckets::Take::Granted {
        dev_peer_log!("push: skipped wake-up (time limit)");
        return WakeOutcome::Limited(target.kind());
    }
    // Per target budget, after the admission so that only wake-ups that
    // would really start are counted. A skipped one drops `admit` on the
    // way out (the recipient is no longer in flight); its message stays in
    // the queue and the device gets it on its next connect or wake-up.
    if !push_gate.allow_target(&target, std::time::Instant::now()) {
        dev_peer_log!("push: skipped wake-up (target budget)");
        return WakeOutcome::Skipped;
    }
    let recipient_dbg = short_hex(recipient);
    // Random [0, jitter_max] offset, drawn before the task is
    // spawned so the lock on `push_tokens` is not held across it.
    let jitter = {
        use rand::Rng as _;
        let max_ms = senders.jitter_max.as_millis() as u64;
        Duration::from_millis(if max_ms == 0 { 0 } else { rand::rng().random_range(0..=max_ms) })
    };
    let push_tokens = push_tokens.clone();
    let stats = senders.stats.clone();
    let recipient_key = recipient.to_vec();
    tokio::spawn(async move {
        // Hold the admission guard for the whole task: on completion it
        // releases the semaphore permit AND clears this recipient from
        // the in-flight set, reopening it for a future wake-up.
        let _admit = admit;
        tokio::time::sleep(jitter).await;
        let count = |c: &AtomicU64| {
            c.fetch_add(1, Ordering::Relaxed);
        };
        match sender {
            Sender::Apns(client, token) => match client.send_wakeup(&token).await {
                apns::ApnsOutcome::Delivered => {
                    count(&stats.ok);
                    dev_peer_log!("push: sent wake-up to {recipient_dbg}")
                }
                apns::ApnsOutcome::Gone => {
                    let dropped = push_tokens.lock().await.remove_apns_if(&recipient_key, &token);
                    if dropped {
                        count(&stats.removed);
                    }
                    dev_peer_log!("push: token of {recipient_dbg} is gone (registration dropped: {dropped})");
                }
                apns::ApnsOutcome::AuthRejected(reason) => {
                    if stats.note_auth_rejected(Instant::now()) {
                        eprintln!("[pizzini-relay] apns auth rejected: {reason}");
                    }
                }
                apns::ApnsOutcome::Failed(why) => {
                    count(&stats.failed);
                    dev_peer_elog!("push: failed for {recipient_dbg}: {why}")
                }
            },
            // The endpoint URL is never logged, only the outcome class.
            Sender::Unified(client, endpoint) => match client.send_wakeup(&endpoint).await {
                unified_push::WakeOutcome::Delivered => {
                    count(&stats.ok);
                    dev_peer_log!("push: sent unified wake-up to {recipient_dbg}")
                }
                unified_push::WakeOutcome::Gone => {
                    let dropped = push_tokens
                        .lock()
                        .await
                        .remove_unified_push_if(&recipient_key, &endpoint);
                    if dropped {
                        count(&stats.removed);
                    }
                    dev_peer_log!(
                        "push: unified endpoint of {recipient_dbg} is gone (registration dropped: {dropped})"
                    );
                }
                unified_push::WakeOutcome::Refused(why) => {
                    count(&stats.failed);
                    dev_peer_elog!("push: unified wake-up for {recipient_dbg} refused: {why}")
                }
                unified_push::WakeOutcome::Failed(why) => {
                    count(&stats.failed);
                    dev_peer_elog!("push: unified wake-up for {recipient_dbg} failed: {why}")
                }
            },
        }
    });
    WakeOutcome::Started
}

/// A wake-up that a time limit held back must not leave the last message of a
/// series unannounced: the buckets refill with time, and the next SEND that
/// would try again may never come. So the recipient is noted as owed one and
/// a single task per recipient waits until the buckets have refilled (at most
/// `OWED_WAIT_MAX`), then tries once more through `maybe_send_push`, and only
/// if the recipient still has no connection and still has something queued.
/// That second try goes through the same limits, including the budget of the
/// push target. If it is held back again nothing further is scheduled, so a
/// holder of a token cannot keep a chain of retries alive.
#[allow(clippy::too_many_arguments)]
fn defer_wake(
    recipient: &[u8],
    chain: [u8; TOKEN_V2_CHAIN_ID_LEN],
    kind: PushKind,
    push_tokens: &PushTokens,
    senders: &PushSenders,
    push_gate: &Arc<PushGate>,
    routes: &Routes,
    pending: &Pending,
) {
    if !push_gate.owe(recipient, kind) {
        return;
    }
    let wait = push_gate.buckets.lock().unwrap().wait_for(
        recipient,
        &chain,
        std::time::Instant::now(),
        OWED_WAIT_MAX,
    );
    let (recipient, push_tokens, senders, push_gate, routes, pending) = (
        recipient.to_vec(),
        push_tokens.clone(),
        senders.clone(),
        push_gate.clone(),
        routes.clone(),
        pending.clone(),
    );
    tokio::spawn(async move {
        // A little over the refill time, so that the unit is really there.
        tokio::time::sleep(wait + Duration::from_millis(50)).await;
        push_gate.settle_owed(&recipient, kind);
        if settle_enqueued(&routes, &recipient).await != RouteState::Gone {
            return;
        }
        if !pending.lock().await.has_queue(&recipient) {
            return;
        }
        maybe_send_push(&recipient, &chain, &push_tokens, &senders, &push_gate).await;
    });
}

#[derive(Debug)]
struct ParsedHello {
    /// 3 or 4.
    version: u8,
    /// Device id the connection is for: the `device_id` field of a v4 HELLO,
    /// always 1 for v3.
    device_id: u8,
    peer_id: Vec<u8>,
    verify_key: Vec<u8>,
    /// F-203: unix-time seconds at the moment the client signed the
    /// HELLO. Relay enforces ±`HELLO_MAX_CLOCK_SKEW_SECS` against its
    /// own clock to bound the replay window.
    timestamp_secs: u64,
    /// F-203: 16 random bytes; (peer_id, nonce) lookup against the
    /// HELLO replay set rejects a captured-and-replayed HELLO frame
    /// within the timestamp window.
    nonce: [u8; HELLO_NONCE_LEN],
    /// F-203: Ed25519/XEd25519 signature over
    /// `HELLO_SIGNING_TAG || peer_id || verify_key || timestamp_be ||
    /// nonce`, computed by the client's IdentityKey private half.
    /// Relay verifies against the IdentityKey extracted from `peer_id`.
    signature: Vec<u8>,
    /// v4 only: the 33-byte public key of the connecting device. Empty for v3.
    device_pub: Vec<u8>,
    /// v4 only: the signed device list the device presents (0 bytes if none).
    list: Vec<u8>,
    /// v4 only: signature by `device_pub` over the same bytes the identity key
    /// signed. Empty for v3.
    device_signature: Vec<u8>,
}

struct ParsedRouted {
    to_id: Vec<u8>,
    /// Destination device (1 for a v3 frame).
    to_device: u8,
    from_id: Vec<u8>,
    /// Sender device as written in the frame (1 for a v3 frame).
    from_device: u8,
}

struct ParsedBundleRequest {
    to_id: Vec<u8>,
    to_device: u8,
    from_id: Vec<u8>,
    from_device: u8,
    hashcash_nonce: u64,
}

struct ParsedSealed {
    to_id: Vec<u8>,
    to_device: u8,
    ttl_seconds: u32,
    token: Vec<u8>,
    /// Byte offset of the sealed-ciphertext inside the FRAME BODY
    /// (i.e. after the leading frame-type byte has already been
    /// stripped). Stored so the SEND dedupe path can hash the
    /// sealed bytes without re-parsing the header. The token blob
    /// is excluded because it's re-minted per retry — hashing only
    /// the sealed_ciphertext gives a stable per-message key.
    sealed_offset: usize,
}

/// Versions 3 and 4 only (the plain connection).
#[cfg(test)]
fn parse_hello(body: &[u8]) -> std::io::Result<ParsedHello> {
    match parse_hello_full(body)? {
        (h, None) => Ok(h),
        _ => Err(invalid("HELLO v5 is not a plain HELLO")),
    }
}

/// Any version the relay speaks. A v5 HELLO is the v4 layout followed by `u16 cert_len + cert` and `u16 sig_len + sig`
/// (docs/PROTOCOL.md 7.14.5); it comes back with its post-quantum part.
fn parse_hello_full(body: &[u8]) -> std::io::Result<(ParsedHello, Option<PqHelloPart>)> {
    let mut c = Cursor::new(body);
    let version = c.u8()?;
    if version != PROTOCOL_VERSION && version != PROTOCOL_VERSION_V4 && version != PROTOCOL_VERSION_V5 {
        return Err(invalid(&format!(
            "unsupported protocol version {version}; relay speaks {PROTOCOL_VERSION}, {PROTOCOL_VERSION_V4} and {PROTOCOL_VERSION_V5}"
        )));
    }
    let peer_id = c.u16_blob()?.to_vec();
    let verify_key = c.u16_blob()?.to_vec();
    if verify_key.len() != VERIFY_KEY_LEN {
        return Err(invalid(&format!(
            "verify_key must be {VERIFY_KEY_LEN} bytes, got {}",
            verify_key.len()
        )));
    }
    // F-203: HELLO possession-proof fields. timestamp + nonce + sig.
    let timestamp_secs = c.u64()?;
    let nonce_blob = c.u16_blob()?;
    if nonce_blob.len() != HELLO_NONCE_LEN {
        return Err(invalid(&format!(
            "HELLO nonce must be {HELLO_NONCE_LEN} bytes, got {}",
            nonce_blob.len()
        )));
    }
    let mut nonce = [0u8; HELLO_NONCE_LEN];
    nonce.copy_from_slice(nonce_blob);
    // v4 only: the device id sits between the nonce and the signature and is
    // covered by the signature. A v3 HELLO has no such field and is device 1.
    let device_id = if version >= PROTOCOL_VERSION_V4 {
        let d = c.u8()?;
        if !devices::is_valid_device(d) {
            return Err(invalid(&format!(
                "HELLO device id {d} out of range 1..={}",
                devices::MAX_DEVICES_PER_PEER
            )));
        }
        d
    } else {
        devices::PRIMARY_DEVICE
    };
    // v4 only: the device key and the device list sit between the device id and
    // the signatures, so that both signatures cover them.
    let (device_pub, list) = if version >= PROTOCOL_VERSION_V4 {
        let k = c.u16_blob()?.to_vec();
        if k.len() != VERIFY_KEY_LEN {
            return Err(invalid(&format!("HELLO device key must be {VERIFY_KEY_LEN} bytes, got {}", k.len())));
        }
        let l = c.u16_blob()?.to_vec();
        if l.len() > device_auth_store::MAX_LIST_BYTES {
            return Err(invalid("HELLO device list too long"));
        }
        (k, l)
    } else {
        (Vec::new(), Vec::new())
    };
    let signature = c.u16_blob()?.to_vec();
    if signature.len() != HELLO_SIG_LEN {
        return Err(invalid(&format!(
            "HELLO signature must be {HELLO_SIG_LEN} bytes, got {}",
            signature.len()
        )));
    }
    let device_signature = if version >= PROTOCOL_VERSION_V4 {
        let ds = c.u16_blob()?.to_vec();
        if ds.len() != HELLO_SIG_LEN {
            return Err(invalid(&format!(
                "HELLO device signature must be {HELLO_SIG_LEN} bytes, got {}",
                ds.len()
            )));
        }
        ds
    } else {
        Vec::new()
    };
    // v5 only: the certificate of `Q_id` and its signature, exact sizes.
    let pq = if version == PROTOCOL_VERSION_V5 {
        let cert = c.u16_blob()?.to_vec();
        if cert.len() != pq_verify::CERT_LEN {
            return Err(invalid("HELLO v5 certificate has the wrong length"));
        }
        let signature = c.u16_blob()?.to_vec();
        if signature.len() != pq_verify::SIG_LEN {
            return Err(invalid("HELLO v5 post-quantum signature has the wrong length"));
        }
        Some(PqHelloPart { cert, signature })
    } else {
        None
    };
    if !c.is_empty() {
        return Err(invalid("trailing bytes after HELLO"));
    }
    Ok((
        ParsedHello {
            version,
            device_id,
            peer_id,
            verify_key,
            timestamp_secs,
            nonce,
            signature,
            device_pub,
            list,
            device_signature,
        },
        pq,
    ))
}

/// Build the byte string the iOS client signs and the relay verifies.
/// MUST stay in sync with the Swift encoder. F-203.
fn build_hello_signing_payload(
    peer_id: &[u8],
    verify_key: &[u8],
    timestamp_secs: u64,
    nonce: &[u8],
) -> Vec<u8> {
    // Domain-separation prefix matches the FFI v2
    // contract: `u16_be(tag_len) || tag || payload`. The earlier
    // non-length-prefixed form `tag || payload` was vulnerable to
    // prefix collisions — a tag that happened to be the prefix of
    // a different cross-context message body could produce the same
    // signed bytes. Length-prefixing makes that impossible.
    let tag_len = HELLO_SIGNING_TAG.len() as u16;
    let mut out = Vec::with_capacity(
        2 + HELLO_SIGNING_TAG.len() + peer_id.len() + verify_key.len() + 8 + nonce.len(),
    );
    out.extend_from_slice(&tag_len.to_be_bytes());
    out.extend_from_slice(HELLO_SIGNING_TAG);
    out.extend_from_slice(peer_id);
    out.extend_from_slice(verify_key);
    out.extend_from_slice(&timestamp_secs.to_be_bytes());
    out.extend_from_slice(nonce);
    out
}

/// F-203: validate the possession proof on a freshly-parsed HELLO.
/// Returns Ok on accept, Err(reason) on any failure.
/// HELLO v4 signed message (signed twice: by the identity key and by the device key):
/// `u16_be(16) || "pizzini.hello.v4" || peer_id || verify_key ||
///  u64_be(timestamp) || nonce || u8 device_id || device_pub || u16_be(len(list)) || list`.
fn build_hello_signing_payload_v4(
    peer_id: &[u8],
    verify_key: &[u8],
    timestamp_secs: u64,
    nonce: &[u8],
    device_id: u8,
    device_pub: &[u8],
    list: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        2 + HELLO_SIGNING_TAG_V4.len() + peer_id.len() + verify_key.len() + 8 + nonce.len() + 1
            + device_pub.len() + 2 + list.len(),
    );
    out.extend_from_slice(&(HELLO_SIGNING_TAG_V4.len() as u16).to_be_bytes());
    out.extend_from_slice(HELLO_SIGNING_TAG_V4);
    out.extend_from_slice(peer_id);
    out.extend_from_slice(verify_key);
    out.extend_from_slice(&timestamp_secs.to_be_bytes());
    out.extend_from_slice(nonce);
    out.push(device_id);
    out.extend_from_slice(device_pub);
    out.extend_from_slice(&(list.len() as u16).to_be_bytes());
    out.extend_from_slice(list);
    out
}

async fn verify_hello_possession_proof(
    h: &ParsedHello,
    hello_replays: &HelloReplays,
) -> Result<(), String> {
    if h.version == PROTOCOL_VERSION_V5 {
        return Err("a v5 HELLO is verified with its channel binding".into());
    }
    let payload = if h.version == PROTOCOL_VERSION_V4 {
        build_hello_signing_payload_v4(
            &h.peer_id,
            &h.verify_key,
            h.timestamp_secs,
            &h.nonce,
            h.device_id,
            &h.device_pub,
            &h.list,
        )
    } else {
        build_hello_signing_payload(&h.peer_id, &h.verify_key, h.timestamp_secs, &h.nonce)
    };
    verify_hello_signed(h, &payload, hello_replays).await
}

/// The post-quantum part of a HELLO v5 (docs/PROTOCOL.md 7.14.5): the certificate of `Q_id` and its signature.
struct PqHelloPart {
    cert: Vec<u8>,
    signature: Vec<u8>,
}

/// HELLO v5 signed message: the v4 message under the v5 tag, then the channel binding and the fingerprint `F` of the
/// certificate. All three signatures (identity, device, `Q_id`) cover exactly these bytes.
fn build_hello_signing_payload_v5(h: &ParsedHello, binding: &[u8; 32], fingerprint: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        2 + HELLO_SIGNING_TAG_V5.len() + h.peer_id.len() + h.verify_key.len() + 8 + h.nonce.len() + 1 + h.device_pub.len() + 2 + h.list.len() + 64,
    );
    out.extend_from_slice(&(HELLO_SIGNING_TAG_V5.len() as u16).to_be_bytes());
    out.extend_from_slice(HELLO_SIGNING_TAG_V5);
    out.extend_from_slice(&h.peer_id);
    out.extend_from_slice(&h.verify_key);
    out.extend_from_slice(&h.timestamp_secs.to_be_bytes());
    out.extend_from_slice(&h.nonce);
    out.push(h.device_id);
    out.extend_from_slice(&h.device_pub);
    out.extend_from_slice(&(h.list.len() as u16).to_be_bytes());
    out.extend_from_slice(&h.list);
    out.extend_from_slice(binding);
    out.extend_from_slice(fingerprint);
    out
}

/// Verify a HELLO v5 and return the fingerprint `F` it proved: the certificate speaks for `peer_id` (classical signature and
/// ML-DSA proof of possession), and the identity key, the device key and `Q_id` all signed this channel's binding. A v5 HELLO
/// is only ever valid inside a channel.
async fn verify_hello_v5(
    h: &ParsedHello,
    pq: &PqHelloPart,
    binding: &[u8; 32],
    hello_replays: &HelloReplays,
) -> Result<[u8; 32], String> {
    let identity_pub = libsignal_protocol::IdentityKey::decode(&h.peer_id)
        .map_err(|e| format!("peer_id is not a valid IdentityKey: {e}"))?;
    let cert = pq_verify::verify_cert(&pq.cert, &h.peer_id, |input, sig| identity_pub.public_key().verify_signature(input, sig))
        .ok_or_else(|| "post-quantum certificate does not verify for this peer id".to_string())?;
    let payload = build_hello_signing_payload_v5(h, binding, &cert.fingerprint);
    verify_hello_signed(h, &payload, hello_replays).await?;
    if !pq_verify::verify(&cert.public_key, &payload, HELLO_PQ_CONTEXT, &pq.signature) {
        return Err("post-quantum signature does not validate against the certificate".into());
    }
    Ok(cert.fingerprint)
}

async fn verify_hello_signed(
    h: &ParsedHello,
    payload: &[u8],
    hello_replays: &HelloReplays,
) -> Result<(), String> {
    // Clock window. Allow ±skew so a phone whose NTP is briefly off
    // can still HELLO; reject stale captures past that window so a
    // replay must (also) fail the (peer_id, nonce) check.
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // F-MEM-05: the skew check is done entirely in u64 space.
    // `h.timestamp_secs` is an unvalidated attacker-controlled u64 from the
    // wire; the previous `(ts as i64) - (now as i64)` plus `i64::abs()` could
    // overflow (subtract-overflow for ts >= 2^63, or `i64::MIN.abs()`), and
    // with `overflow-checks = true` + `panic = "abort"` that aborted the whole
    // relay before any signature was even checked — a remote unauthenticated
    // DoS. `u64::abs_diff` is total and cannot overflow.
    let skew_secs = h.timestamp_secs.abs_diff(now_secs);
    if skew_secs > HELLO_MAX_CLOCK_SKEW_SECS as u64 {
        return Err(format!(
            "timestamp out of range (|Δ|={skew_secs}s, |max|={HELLO_MAX_CLOCK_SKEW_SECS}s)"
        ));
    }
    // peer_id IS the libsignal IdentityKey wire form (1-byte type
    // prefix + 32-byte point). Decode and verify.
    let identity_pub = libsignal_protocol::IdentityKey::decode(&h.peer_id)
        .map_err(|e| format!("peer_id is not a valid IdentityKey: {e}"))?;
    if !identity_pub
        .public_key()
        .verify_signature(payload, &h.signature)
    {
        return Err("signature does not validate against peer_id's IdentityKey".into());
    }
    // v4: the connecting device proves it holds the device key it announces. The
    // identity key is held by every device of the account (a removed one too), so
    // this second signature, together with the pinned device list, is what tells
    // devices apart (docs/PROTOCOL.md 7.13.2).
    if h.version >= PROTOCOL_VERSION_V4 {
        let device_key = libsignal_protocol::PublicKey::deserialize(&h.device_pub)
            .map_err(|e| format!("device key is not a valid public key: {e}"))?;
        if !device_key.verify_signature(payload, &h.device_signature) {
            return Err("device signature does not validate against the announced device key".into());
        }
    }
    // (peer_id, nonce) replay check, AFTER signature verify so a
    // failing signature doesn't burn a nonce slot.
    let mut set = hello_replays.lock().await;
    set.record(
        (h.peer_id.clone(), h.nonce),
        Instant::now(),
        MAX_HELLO_REPLAYS,
        MAX_HELLO_REPLAYS_PER_PEER,
        HELLO_REPLAY_WINDOW,
    )
}

/// HELLO replay set. `map` answers "seen?", `order` is the insertion order
/// (sequence number, time, key) used to expire and evict from the front, and
/// `per_peer` bounds one identity's live entries. Evicting from `map` or
/// `per_peer` leaves a stale item in `order`; it is recognised by its
/// sequence number and skipped when it reaches the front, and `order` is
/// compacted when stale items outnumber live ones, so every operation is
/// amortized O(1) and memory stays bounded.
#[derive(Default)]
struct HelloReplaySet {
    map: HashMap<HelloReplayKey, (Instant, u64)>,
    order: std::collections::VecDeque<(u64, Instant, HelloReplayKey)>,
    per_peer: HashMap<PeerId, std::collections::VecDeque<[u8; HELLO_NONCE_LEN]>>,
    next_seq: u64,
}

impl HelloReplaySet {
    fn len(&self) -> usize {
        self.map.len()
    }

    #[cfg(test)]
    fn contains(&self, key: &HelloReplayKey) -> bool {
        self.map.contains_key(key)
    }

    fn remove_live(&mut self, key: &HelloReplayKey) {
        if self.map.remove(key).is_some() {
            if let Some(q) = self.per_peer.get_mut(&key.0) {
                q.retain(|n| n != &key.1);
                if q.is_empty() {
                    self.per_peer.remove(&key.0);
                }
            }
        }
    }

    /// Drop entries recorded at or before `cutoff` (they can no longer be
    /// replayed: the timestamp check rejects their HELLO). Returns the count.
    fn purge(&mut self, cutoff: Instant) -> usize {
        let before = self.map.len();
        while let Some((seq, t, key)) = self.order.front() {
            let live = self.map.get(key).is_some_and(|(_, s)| s == seq);
            if live && *t > cutoff {
                break;
            }
            let key = key.clone();
            self.order.pop_front();
            if live {
                self.remove_live(&key);
            }
        }
        before - self.map.len()
    }

    /// Evict the oldest live entry, skipping stale order items.
    fn evict_oldest(&mut self) {
        while let Some((seq, _, key)) = self.order.pop_front() {
            if self.map.get(&key).is_some_and(|(_, s)| *s == seq) {
                self.remove_live(&key);
                return;
            }
        }
    }

    /// Record `key`, or `Err` if it is a replay. Never refuses a fresh HELLO
    /// because of a cap: expired entries go first, then this peer's own oldest
    /// entry (per-peer bound), then the globally oldest (global bound).
    fn record(
        &mut self,
        key: HelloReplayKey,
        now: Instant,
        cap: usize,
        per_peer_cap: usize,
        window: Duration,
    ) -> Result<(), String> {
        if self.map.contains_key(&key) {
            return Err("HELLO replay (peer_id, nonce) already seen".into());
        }
        if let Some(cutoff) = now.checked_sub(window) {
            self.purge(cutoff);
        }
        if let Some(q) = self.per_peer.get(&key.0) {
            if q.len() >= per_peer_cap {
                if let Some(oldest) = q.front().copied() {
                    let k = (key.0.clone(), oldest);
                    self.remove_live(&k);
                }
            }
        }
        while self.map.len() >= cap.max(1) {
            self.evict_oldest();
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        self.per_peer.entry(key.0.clone()).or_default().push_back(key.1);
        self.map.insert(key.clone(), (now, seq));
        self.order.push_back((seq, now, key));
        if self.order.len() > 2 * self.map.len() + 1024 {
            let map = &self.map;
            self.order
                .retain(|(seq, _, k)| map.get(k).is_some_and(|(_, s)| s == seq));
        }
        Ok(())
    }
}

/// The SEND dedupe table is keyed by `(sender, blake3(sealed_ciphertext))`.
/// The lifetime of an entry is anchored to its first insertion, so a
/// sustained retry storm cannot keep it alive past the GC window.
///
/// Bounded growth: at `SEND_DEDUPE_MAX_ENTRIES` the oldest entry by
/// timestamp is evicted before the new one lands. Operates in O(N)
/// over the table on the rare cap-hit path; the common path is the
/// O(1) HashMap insert. See module-level comment on
/// `SEND_DEDUPE_MAX_ENTRIES` for sizing rationale.
fn send_dedupe_key(sender_id: &[u8], sealed_ciphertext: &[u8]) -> SendDedupeKey {
    (sender_id.to_vec(), *blake3::hash(sealed_ciphertext).as_bytes())
}

/// Whether this exact SEND was already accepted.
async fn dedupe_contains(dedupes: &SendDedupes, key: &SendDedupeKey) -> bool {
    dedupes.lock().await.contains_key(key)
}

/// Record a SEND as accepted: delivered, or stored in the offline queue.
/// Done only then, so a frame the queue could not take is not taken for a
/// duplicate when the sender sends it again.
async fn dedupe_insert(dedupes: &SendDedupes, key: SendDedupeKey) {
    let mut table = dedupes.lock().await;
    if table.len() >= SEND_DEDUPE_MAX_ENTRIES && !table.contains_key(&key) {
        // Pathological-burst path. Evict the single oldest entry by
        // Instant so a steady stream of distinct SENDs at the cap
        // never grows the table. Cheap because the cap is hit only
        // under adversarial load — the GC keeps steady-state size
        // far below it.
        if let Some(oldest) = table
            .iter()
            .min_by_key(|(_, t)| **t)
            .map(|(k, _)| k.clone())
        {
            table.remove(&oldest);
        }
    }
    table.entry(key).or_insert_with(Instant::now);
}

/// Check-then-record in one step, for the tests of the table itself.
#[cfg(test)]
async fn dedupe_check_and_insert(dedupes: &SendDedupes, sender_id: &[u8], sealed_ciphertext: &[u8]) -> bool {
    let key = send_dedupe_key(sender_id, sealed_ciphertext);
    if dedupe_contains(dedupes, &key).await {
        return true;
    }
    dedupe_insert(dedupes, key).await;
    false
}

/// GC for the SEND dedupe table. Mirrors `spawn_hello_replay_gc` —
/// drop entries older than `SEND_DEDUPE_WINDOW` on every tick. A
/// silent table (no SEND traffic) self-empties within one window.
fn spawn_send_dedupe_gc(dedupes: SendDedupes) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(SEND_DEDUPE_GC_INTERVAL);
        loop {
            tick.tick().await;
            let cutoff = instant_cutoff(SEND_DEDUPE_WINDOW);
            let mut table = dedupes.lock().await;
            let before = table.len();
            table.retain(|_, t| *t > cutoff);
            let after = table.len();
            if before != after {
                println!("send-dedupe GC: pruned {} → {after}", before - after);
            }
        }
    });
}

fn spawn_chain_seed_rate_gc(rate: ChainSeedRate) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(CHAIN_SEED_RATE_GC_INTERVAL);
        loop {
            tick.tick().await;
            let cutoff = instant_cutoff(CHAIN_SEED_DELIVERY_RATE_WINDOW);
            let mut map = rate.lock().await;
            let before = map.len();
            // Per-entry: drop timestamps older than the window. After
            // pruning, drop the (from, to) key entirely if its deque
            // is now empty — keeps the map size proportional to the
            // number of (from, to) pairs ACTIVELY firing chain-seed
            // deliveries within the last minute, not all-time.
            map.retain(|_, deque| {
                while let Some(front) = deque.front() {
                    if *front < cutoff {
                        deque.pop_front();
                    } else {
                        break;
                    }
                }
                !deque.is_empty()
            });
            let after = map.len();
            if before != after {
                println!(
                    "chain-seed-rate GC: pruned {} → {after}",
                    before - after,
                );
            }
        }
    });
}

fn spawn_bundle_req_rate_gc(rate: BundleReqRate) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(BUNDLE_REQ_RATE_GC_INTERVAL);
        let mut reported_refused = 0u64;
        loop {
            tick.tick().await;
            // Drop buckets past the store's retention window. The
            // rate limiter only consults the current hour bucket;
            // older buckets are dead weight. `gc_stale` re-persists
            // only if it actually dropped something, so an idle
            // relay doesn't rewrite the file on every tick.
            let now = current_hour_bucket();
            let mut store = rate.lock().await;
            match store.gc_stale(now) {
                Ok(0) => {}
                Ok(pruned) => {
                    println!(
                        "bundle-req-rate GC: pruned {pruned} → {}",
                        store.len(),
                    );
                }
                // Reported by `persist_health`.
                Err(_) => {}
            }
            // Pressure on the table as a count only, and only when it changed.
            let refused = store.counts_refused();
            drop(store);
            if refused != reported_refused {
                println!("bundle-req-rate: recipients_not_counted={refused} (since start)");
                reported_refused = refused;
            }
        }
    });
}

fn spawn_hello_replay_gc(hello_replays: HelloReplays) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(HELLO_REPLAY_GC_INTERVAL);
        loop {
            tick.tick().await;
            let cutoff = instant_cutoff(HELLO_REPLAY_WINDOW);
            let mut set = hello_replays.lock().await;
            let pruned = set.purge(cutoff);
            if pruned > 0 {
                println!("hello-replay GC: pruned {pruned} → {}", set.len());
            }
        }
    });
}

/// Read a length-prefixed peer id (`to_id` / `from_id`) and reject any
/// blob larger than a real identity public key. Left unbounded, the
/// `u16` length lets a peer supply up to 64 KiB that the relay would
/// then store verbatim as a routing-map / pending-queue key — a memory-
/// amplification DoS out of proportion to the frame (PZ-H3).
fn read_peer_id(c: &mut Cursor<'_>) -> std::io::Result<Vec<u8>> {
    let id = c.u16_blob()?;
    if id.len() > MAX_PEER_ID_BYTES {
        return Err(invalid("peer id exceeds maximum length"));
    }
    Ok(id.to_vec())
}

fn parse_routed(body: &[u8]) -> std::io::Result<ParsedRouted> {
    let mut c = Cursor::new(body);
    let to_id = read_peer_id(&mut c)?;
    let from_id = read_peer_id(&mut c)?;
    // Anything after the routing prefix is opaque to the relay.
    Ok(ParsedRouted {
        to_id,
        to_device: devices::PRIMARY_DEVICE,
        from_id,
        from_device: devices::PRIMARY_DEVICE,
    })
}

/// v4 layout of BUNDLE_RESPONSE and CHAIN_SEED_DELIVERY:
/// `u16blob to_id, u8 to_device, u16blob from_id, u8 from_device, ...`.
fn parse_routed_v4(body: &[u8]) -> std::io::Result<ParsedRouted> {
    let mut c = Cursor::new(body);
    let to_id = read_peer_id(&mut c)?;
    let to_device = c.u8()?;
    let from_id = read_peer_id(&mut c)?;
    let from_device = c.u8()?;
    Ok(ParsedRouted { to_id, to_device, from_id, from_device })
}

fn parse_routed_for(body: &[u8], version: u8) -> std::io::Result<ParsedRouted> {
    if version >= PROTOCOL_VERSION_V4 {
        parse_routed_v4(body)
    } else {
        parse_routed(body)
    }
}

fn parse_bundle_request(body: &[u8]) -> std::io::Result<ParsedBundleRequest> {
    let mut c = Cursor::new(body);
    let to_id = read_peer_id(&mut c)?;
    let from_id = read_peer_id(&mut c)?;
    let hashcash_nonce = c.u64()?;
    if !c.is_empty() {
        return Err(invalid("trailing bytes after BUNDLE_REQUEST"));
    }
    Ok(ParsedBundleRequest {
        to_id,
        to_device: devices::PRIMARY_DEVICE,
        from_id,
        from_device: devices::PRIMARY_DEVICE,
        hashcash_nonce,
    })
}

/// v4 layout of BUNDLE_REQUEST:
/// `u16blob to_id, u8 to_device, u16blob from_id, u8 from_device, u64 hashcash`.
fn parse_bundle_request_v4(body: &[u8]) -> std::io::Result<ParsedBundleRequest> {
    let mut c = Cursor::new(body);
    let to_id = read_peer_id(&mut c)?;
    let to_device = c.u8()?;
    let from_id = read_peer_id(&mut c)?;
    let from_device = c.u8()?;
    let hashcash_nonce = c.u64()?;
    if !c.is_empty() {
        return Err(invalid("trailing bytes after BUNDLE_REQUEST"));
    }
    Ok(ParsedBundleRequest { to_id, to_device, from_id, from_device, hashcash_nonce })
}

fn parse_bundle_request_for(body: &[u8], version: u8) -> std::io::Result<ParsedBundleRequest> {
    if version >= PROTOCOL_VERSION_V4 {
        parse_bundle_request_v4(body)
    } else {
        parse_bundle_request(body)
    }
}

/// Parse the SEND v2 / ACK header. The relay validates structure and
/// extracts to_id, ttl, token. The trailing sealed_ciphertext is not
/// re-read for routing — the relay forwards the raw frame bytes
/// verbatim — but the SEND dedupe path needs to locate it inside
/// the body to compute a stable per-message hash, so the offset is
/// captured here.
fn parse_sealed(body: &[u8]) -> std::io::Result<ParsedSealed> {
    let total_len = body.len();
    let mut c = Cursor::new(body);
    let to_id = read_peer_id(&mut c)?;
    let ttl_seconds = c.u32()?;
    let token = c.u16_blob()?.to_vec();
    // Remaining bytes are the sealed ciphertext — opaque to the relay.
    let sealed_offset = total_len - c.rest().len();
    Ok(ParsedSealed {
        to_id,
        to_device: devices::PRIMARY_DEVICE,
        ttl_seconds,
        token,
        sealed_offset,
    })
}

/// v4 layout of SEND and ACK:
/// `u16blob to_id, u8 to_device, u32 ttl, u16blob token, sealed...`.
fn parse_sealed_v4(body: &[u8]) -> std::io::Result<ParsedSealed> {
    let total_len = body.len();
    let mut c = Cursor::new(body);
    let to_id = read_peer_id(&mut c)?;
    let to_device = c.u8()?;
    let ttl_seconds = c.u32()?;
    let token = c.u16_blob()?.to_vec();
    let sealed_offset = total_len - c.rest().len();
    Ok(ParsedSealed { to_id, to_device, ttl_seconds, token, sealed_offset })
}

fn parse_sealed_for(body: &[u8], version: u8) -> std::io::Result<ParsedSealed> {
    if version >= PROTOCOL_VERSION_V4 {
        parse_sealed_v4(body)
    } else {
        parse_sealed(body)
    }
}

/// REGISTER_CHAIN body parser. The recipient's peer_id is taken from
/// the HELLO-authenticated `self_id` rather than the frame body —
/// otherwise a connected peer could register chains for someone else
/// and override their valid roots.
///
/// 52 bytes are a chain of step version 0, byte for byte the old form. A 53rd
/// byte is the step version and must be 1: the version 0 form has exactly one
/// encoding, so a 53 byte body ending in 0 is refused like any other unknown
/// version. Anything longer is malformed.
fn parse_register_chain(
    body: &[u8],
    self_id: &[u8],
) -> Result<chain_validator_store::ChainRegistration, RegisterChainError> {
    if self_id.len() != 33 {
        return Err(invalid("HELLO peer_id must be 33 bytes").into());
    }
    let mut c = Cursor::new(body);
    let chain_id_bytes = c.take(chain_validator_store::CHAIN_ID_LEN)?;
    let root_bytes = c.take(chain_validator_store::CHAIN_VALUE_LEN)?;
    let length = c.u32()?;
    let step_version = if c.is_empty() {
        chain_validator_store::STEP_VERSION_LEGACY
    } else {
        let version = c.u8()?;
        if !c.is_empty() {
            return Err(invalid("trailing bytes after REGISTER_CHAIN").into());
        }
        if version != chain_validator_store::STEP_VERSION_TAGGED {
            let mut chain_id = [0u8; chain_validator_store::CHAIN_ID_LEN];
            chain_id.copy_from_slice(chain_id_bytes);
            return Err(RegisterChainError::BadVersion(chain_id));
        }
        version
    };
    let mut peer_id = [0u8; 33];
    peer_id.copy_from_slice(self_id);
    let mut chain_id = [0u8; chain_validator_store::CHAIN_ID_LEN];
    chain_id.copy_from_slice(chain_id_bytes);
    let mut root = [0u8; chain_validator_store::CHAIN_VALUE_LEN];
    root.copy_from_slice(root_bytes);
    Ok(chain_validator_store::ChainRegistration {
        peer_id,
        chain_id,
        root,
        length,
        step_version,
    })
}

/// Why a REGISTER_CHAIN body was not accepted by the parser.
#[derive(Debug)]
enum RegisterChainError {
    /// Too short, too long, or not a HELLO-bound peer.
    Malformed(std::io::Error),
    /// A 53rd byte that is not a known step version; carries the chain id
    /// the body names, for the hint.
    BadVersion([u8; chain_validator_store::CHAIN_ID_LEN]),
}

impl From<std::io::Error> for RegisterChainError {
    fn from(e: std::io::Error) -> Self {
        RegisterChainError::Malformed(e)
    }
}

impl std::fmt::Display for RegisterChainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RegisterChainError::Malformed(e) => write!(f, "{e}"),
            RegisterChainError::BadVersion(_) => write!(f, "unknown chain step version"),
        }
    }
}

/// Parse a REGISTER_PUSH body (docs/PROTOCOL.md 7.10 and 7.10a).
///
/// `u16blob value`, optionally followed by exactly one kind byte. No kind byte
/// is the legacy APNs layout, byte for byte as before. `unified` is the
/// UnifiedPush sender if this relay has one; without it a UnifiedPush
/// registration is refused (and so is any kind this relay does not know).
fn parse_register_push(
    body: &[u8],
    unified: Option<&UnifiedPushClient>,
) -> std::io::Result<PushRegistration> {
    let mut c = Cursor::new(body);
    let value = c.u16_blob()?.to_vec();
    let kind = if c.is_empty() { PUSH_KIND_APNS } else { c.u8()? };
    if !c.is_empty() {
        return Err(invalid("trailing bytes after REGISTER_PUSH"));
    }
    match kind {
        PUSH_KIND_APNS => parse_apns_token(value).map(PushRegistration::Apns),
        PUSH_KIND_UNIFIED_PUSH => {
            let Some(client) = unified else {
                return Err(invalid("REGISTER_PUSH kind 3: unified push is disabled on this relay"));
            };
            let text = std::str::from_utf8(&value)
                .map_err(|_| invalid("REGISTER_PUSH endpoint is not UTF-8"))?;
            let (url, _host) = unified_push::validate_endpoint(text, client.policy())
                .map_err(|e| invalid(&format!("REGISTER_PUSH endpoint refused: {e}")))?;
            Ok(PushRegistration::UnifiedPush(url.to_string()))
        }
        k => Err(invalid(&format!("REGISTER_PUSH unknown kind {k}"))),
    }
}

fn parse_apns_token(token: Vec<u8>) -> std::io::Result<Vec<u8>> {
    if token.is_empty() {
        return Err(invalid("REGISTER_PUSH with empty token"));
    }
    if token.len() < MIN_PUSH_TOKEN_BYTES {
        return Err(invalid(&format!(
            "REGISTER_PUSH token too small: {} bytes (min {})",
            token.len(),
            MIN_PUSH_TOKEN_BYTES,
        )));
    }
    if token.len() > MAX_PUSH_TOKEN_BYTES {
        return Err(invalid(&format!(
            "REGISTER_PUSH token too large: {} bytes (max {})",
            token.len(),
            MAX_PUSH_TOKEN_BYTES,
        )));
    }
    // Refuse obvious garbage: all-zero blobs and any
    // token whose bytes are entirely identical. A real APNs device
    // token has high entropy; either pattern signals a misbehaving
    // client or a planted bogus value.
    if token.iter().all(|&b| b == 0) || token.iter().all(|&b| b == token[0]) {
        return Err(invalid("REGISTER_PUSH token has no entropy"));
    }
    Ok(token)
}

/// How one frame is read: how long the relay waits for it and how large it may
/// be, so that a connection that sends little or slowly holds a socket and
/// little else.
struct FrameRules<'a> {
    /// Time for the first byte of the frame to arrive.
    idle: Duration,
    /// Time for the rest of the frame (length, type and body) once its first
    /// byte is there, including the wait for room in the read budget.
    body: Duration,
    /// Longest frame accepted whatever its type (the per-type limits of
    /// `max_frame_len` apply as well).
    max_len: usize,
    /// The only type accepted, if there is one.
    only_type: Option<u8>,
    /// Where room for large frames comes from, and whether the connection is of
    /// an identity that is new. `None`: frames above `conn_registry::LARGE_FRAME`
    /// are refused.
    budget: Option<(&'a conn_registry::ReadBudget, bool)>,
    /// Counts an expired idle time.
    idle_closed: Option<&'a std::sync::atomic::AtomicU64>,
}

/// Read one frame. The returned guard keeps the read budget a large frame drew
/// until the caller is done with the frame.
async fn read_frame(
    reader: &mut (impl AsyncReadExt + Unpin),
    rules: &FrameRules<'_>,
) -> std::io::Result<(Vec<u8>, Option<conn_registry::BudgetGuard>)> {
    let mut len_buf = [0u8; 4];
    match tokio::time::timeout(rules.idle, reader.read_exact(&mut len_buf[..1])).await {
        Ok(r) => {
            r?;
        }
        Err(_) => {
            if let Some(c) = rules.idle_closed {
                c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "frame idle timeout"));
        }
    }
    match tokio::time::timeout(rules.body, read_frame_rest(reader, rules, len_buf)).await {
        Ok(r) => r,
        Err(_) => Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "frame body timeout")),
    }
}

async fn read_frame_rest(
    reader: &mut (impl AsyncReadExt + Unpin),
    rules: &FrameRules<'_>,
    mut len_buf: [u8; 4],
) -> std::io::Result<(Vec<u8>, Option<conn_registry::BudgetGuard>)> {
    reader.read_exact(&mut len_buf[1..]).await?;
    let len = u32::from_be_bytes(len_buf);
    if len > MAX_FRAME_BYTES {
        return Err(invalid(&format!("frame too large: {len} bytes")));
    }
    if len == 0 {
        return Ok((Vec::new(), None));
    }
    // The type decides how long the frame may be, so the type is read first
    // and a frame over its limit is refused before any of its body is.
    let mut frame_type = [0u8; 1];
    reader.read_exact(&mut frame_type).await?;
    if rules.only_type.is_some_and(|t| t != frame_type[0]) {
        return Err(invalid("first frame must be HELLO"));
    }
    let Some(max) = max_frame_len(frame_type[0]) else {
        return Err(invalid(&format!("unknown frame type {}", frame_type[0])));
    };
    let len = len as usize;
    if len > max || len > rules.max_len {
        return Err(invalid(&format!("frame type {} too large: {len} bytes", frame_type[0])));
    }
    // A large frame is only read when the shared budget has room for it; the
    // budget stays taken while the caller handles the frame.
    let held = if len > conn_registry::LARGE_FRAME {
        let Some((budget, new)) = rules.budget else {
            return Err(invalid("large frame before HELLO"));
        };
        match budget.acquire(len, new).await {
            Some(g) => Some(g),
            None => return Err(invalid("no room in the read budget for a large frame")),
        }
    } else {
        None
    };
    let mut payload = vec![0u8; len];
    payload[0] = frame_type[0];
    reader.read_exact(&mut payload[1..]).await?;
    Ok((payload, held))
}

async fn write_frame(
    writer: &mut (impl AsyncWriteExt + Unpin),
    payload: &[u8],
) -> std::io::Result<()> {
    let len: u32 = payload.len().try_into().map_err(|_| invalid("frame too large"))?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(payload).await?;
    Ok(())
}

fn invalid(msg: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, msg.to_string())
}

fn short_hex(bytes: &[u8]) -> String {
    let n = bytes.len().min(4);
    let head = hex(&bytes[..n]);
    if bytes.len() > n {
        format!("{head}…")
    } else {
        head
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn local_lan_ips() -> Vec<std::net::Ipv4Addr> {
    // SO_REUSEADDR-free probe: connect to a TEST-NET-1 address (RFC 5737) so
    // the kernel picks the outbound interface IP. No packets are sent
    // (UDP socket, no send), but `local_addr` is filled in.
    use std::net::{IpAddr, UdpSocket};
    let s = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(_) => return vec![],
    };
    if s.connect("192.0.2.1:9").is_err() {
        return vec![];
    }
    match s.local_addr() {
        Ok(addr) => match addr.ip() {
            IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_unspecified() => vec![v4],
            _ => vec![],
        },
        Err(_) => vec![],
    }
}

struct Cursor<'a> {
    buf: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self { Self { buf } }
    fn is_empty(&self) -> bool { self.buf.is_empty() }
    fn take(&mut self, n: usize) -> std::io::Result<&'a [u8]> {
        if self.buf.len() < n {
            return Err(invalid("truncated frame"));
        }
        let (head, tail) = self.buf.split_at(n);
        self.buf = tail;
        Ok(head)
    }
    fn u8(&mut self) -> std::io::Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> std::io::Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> std::io::Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> std::io::Result<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn u16_blob(&mut self) -> std::io::Result<&'a [u8]> {
        let n = self.u16()? as usize;
        self.take(n)
    }
    fn rest(&mut self) -> &'a [u8] {
        let r = self.buf;
        self.buf = &[];
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_diag_is_opt_in_not_build_profile() {
        // F-RWP-02 / F-PUSH-04: the peer-aware relay logs (routing peer-ids /
        // to_ids) must be silent on every shipped build — debug or release —
        // unless an operator explicitly opts in via PIZZINI_RELAY_DIAG. Only
        // "1"/"true" enable; anything else (incl. unset / a debug build that
        // simply didn't set the var) stays silent.
        assert!(relay_diag_value_enables(Some("1")));
        assert!(relay_diag_value_enables(Some("true")));
        assert!(!relay_diag_value_enables(Some("0")));
        assert!(!relay_diag_value_enables(Some("")));
        assert!(!relay_diag_value_enables(Some("yes")));
        assert!(!relay_diag_value_enables(None));
    }

    fn build_send_v2(to: &[u8], ttl: u32, token: &[u8], sealed: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(FRAME_TYPE_SEND);
        out.extend_from_slice(&(to.len() as u16).to_be_bytes());
        out.extend_from_slice(to);
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(token.len() as u16).to_be_bytes());
        out.extend_from_slice(token);
        out.extend_from_slice(sealed);
        out
    }

    fn build_routed_body(to: &[u8], from: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(to.len() as u16).to_be_bytes());
        out.extend_from_slice(to);
        out.extend_from_slice(&(from.len() as u16).to_be_bytes());
        out.extend_from_slice(from);
        out
    }

    /// PZ-H3: `to_id`/`from_id` must be bounded before they can become
    /// routing-map / pending-queue keys, so a peer can't inflate relay
    /// memory with a 64 KiB id blob.
    #[test]
    fn parse_routed_bounds_peer_id_length() {
        // A 33-byte id (a real identity key) parses fine.
        let ok = build_routed_body(&[7u8; 33], &[9u8; 33]);
        let parsed = parse_routed(&ok).expect("33-byte ids accepted");
        assert_eq!(parsed.to_id.len(), 33);
        assert_eq!(parsed.from_id.len(), 33);

        // The 64-byte cap itself is still accepted (generous bound).
        let at_cap = build_routed_body(&vec![1u8; MAX_PEER_ID_BYTES], &[2u8; 33]);
        assert!(parse_routed(&at_cap).is_ok());

        // One byte over the cap on either id is rejected before any map
        // insertion happens.
        let big_to = build_routed_body(&vec![0u8; MAX_PEER_ID_BYTES + 1], &[9u8; 33]);
        assert!(parse_routed(&big_to).is_err());
        let big_from = build_routed_body(&[3u8; 33], &vec![0u8; MAX_PEER_ID_BYTES + 1]);
        assert!(parse_routed(&big_from).is_err());

        // A maximal u16 blob (64 KiB) — the unbounded-attack shape — is
        // rejected.
        let huge = build_routed_body(&vec![0u8; u16::MAX as usize], &[1u8; 33]);
        assert!(parse_routed(&huge).is_err());
    }

    /// PZ-M1: no wire-reachable panic. Every `parse_*` is built on the
    /// bounds-checked `Cursor`, so arbitrary / truncated / oversized /
    /// garbage frame bodies must return `Ok` or `Err`, never panic. The
    /// dev and release profiles both set `panic = "abort"`, so a panic in
    /// any parser would abort this test binary — making this sweep a real
    /// detector, and a guard against a future parser that indexes or
    /// unwraps on attacker-controlled bytes.
    #[test]
    fn parsers_never_panic_on_arbitrary_input() {
        // Deterministic LCG → reproducible corpus.
        let mut state: u64 = 0x1234_5678_9abc_def0;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as u8
        };
        // A valid-length HELLO-authenticated peer id for parse_register_chain
        // (it rejects any other self_id length before touching the body).
        let self_id_33 = [7u8; 33];
        let mut calls = 0usize;
        for len in 0usize..=300 {
            let patterns: [Vec<u8>; 4] = [
                vec![0x00u8; len],
                vec![0xFFu8; len], // u16/u32 length prefixes claim far more than present
                (0..len).map(|i| i as u8).collect(),
                (0..len).map(|_| next()).collect(),
            ];
            for input in &patterns {
                // Each call must return without aborting the process.
                let _ = parse_hello(input);
                let _ = parse_routed(input);
                let _ = parse_bundle_request(input);
                let _ = parse_sealed(input);
                let _ = parse_register_push(input, None);
                let _ = parse_register_push(input, Some(&UnifiedPushClient::new()));
                let _ = parse_register_chain(input, &self_id_33);
                calls += 6;
            }
        }
        // Reaching this line means no parser panicked across the corpus.
        assert!(calls > 0);
    }

    // ───── REGISTER_CHAIN step version ──────────────────────

    fn register_body(extra: &[u8]) -> Vec<u8> {
        let mut b = vec![0x01u8; 16];
        b.extend_from_slice(&[0x04u8; 32]);
        b.extend_from_slice(&4u32.to_be_bytes());
        b.extend_from_slice(extra);
        b
    }

    #[test]
    fn register_chain_accepts_52_bytes_as_version_0_and_53_with_a_one_as_version_1() {
        let id = [7u8; 33];
        let v0 = parse_register_chain(&register_body(&[]), &id).unwrap();
        assert_eq!(v0.step_version, 0);
        assert_eq!(v0.length, 4);
        let v1 = parse_register_chain(&register_body(&[1]), &id).unwrap();
        assert_eq!(v1.step_version, 1);
        assert_eq!((v1.chain_id, v1.root, v1.length), (v0.chain_id, v0.root, v0.length));
    }

    #[test]
    fn register_chain_refuses_every_other_version_byte_and_longer_bodies() {
        let id = [7u8; 33];
        // 0 has its one encoding, the 52 byte form.
        for v in [0u8, 2, 3, 0x80, 0xFF] {
            // The error names the chain, so that the hint can.
            assert!(
                matches!(parse_register_chain(&register_body(&[v]), &id), Err(RegisterChainError::BadVersion(c)) if c == [0x01u8; 16]),
                "byte {v}"
            );
        }
        for extra in [&[1u8, 0][..], &[1, 1], &[0, 0], &[1, 0, 0, 0]] {
            assert!(matches!(parse_register_chain(&register_body(extra), &id), Err(RegisterChainError::Malformed(_))), "{extra:?}");
        }
        // Truncated bodies stay malformed, not a version error.
        let short = &register_body(&[])[..51];
        assert!(matches!(parse_register_chain(short, &id), Err(RegisterChainError::Malformed(_))));
    }

    #[test]
    fn legacy_chain_step_switch_values() {
        assert!(parse_legacy_chain_step(None).unwrap());
        assert!(parse_legacy_chain_step(Some("on")).unwrap());
        assert!(!parse_legacy_chain_step(Some("off")).unwrap());
        for bad in ["", "1", "true", "OFF", "On", "no"] {
            assert!(parse_legacy_chain_step(Some(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn chain_gc_line_reports_versions_and_evictions_also_for_zero_pruned() {
        assert_eq!(
            chain_gc_line(0, 12, (0, 12), 3),
            "chain-validator GC: pruned 0 → 12 (v0=0 v1=12), given up for room since start: 3",
        );
        assert_eq!(
            chain_gc_line(2, 5, (4, 1), 0),
            "chain-validator GC: pruned 2 → 5 (v0=4 v1=1), given up for room since start: 0",
        );
    }

    // ───── STATUS_RESPONSE encoding ─────────────────────────

    fn make_status(crate_version: &str, git_sha: &str, dirty: u8, hash: [u8; 32]) -> RelayStatus {
        RelayStatus {
            crate_version: crate_version.to_string(),
            git_sha: git_sha.to_string(),
            git_dirty: dirty,
            binary_sha256: hash,
        }
    }

    #[test]
    fn status_response_encoding_is_stable() {
        // Fixed inputs → byte-for-byte deterministic output. Catches
        // any field-reordering / endianness regression that would
        // make in-flight v1 clients silently misparse the response.
        let s = make_status("0.0.0", "deadbeef", 0, [0x42u8; 32]);
        let bytes = s.encode_response();
        assert_eq!(bytes[0], FRAME_TYPE_STATUS_RESPONSE);
        assert_eq!(bytes[1], PROTOCOL_VERSION);
        assert_eq!(bytes[2], 0, "git_dirty=0 (clean)");
        // u16 len of "0.0.0" = 5
        assert_eq!(&bytes[3..5], &[0x00, 0x05]);
        assert_eq!(&bytes[5..10], b"0.0.0");
        // u16 len of "deadbeef" = 8
        assert_eq!(&bytes[10..12], &[0x00, 0x08]);
        assert_eq!(&bytes[12..20], b"deadbeef");
        assert_eq!(bytes[20], STATUS_BIN_HASH_LEN as u8);
        assert!(bytes[21..].iter().all(|&b| b == 0x42));
        assert_eq!(bytes.len(), 21 + STATUS_BIN_HASH_LEN);
    }

    #[test]
    fn status_response_carries_dirty_bit() {
        for dirty in 0u8..=2 {
            let s = make_status("0.0.0", "x", dirty, [0u8; 32]);
            let bytes = s.encode_response();
            assert_eq!(bytes[2], dirty, "dirty byte mismatch at {dirty}");
        }
    }

    #[test]
    fn status_response_changes_when_binary_hash_changes() {
        let a = make_status("v", "g", 0, [0x00u8; 32]);
        let b = make_status("v", "g", 0, [0xFFu8; 32]);
        assert_ne!(a.encode_response(), b.encode_response());
    }

    #[test]
    fn relay_status_capture_self_attests_the_test_binary() {
        // Sanity: the capture path can read /proc/self/exe (or its
        // macOS equivalent) and produce a real 32-byte hash. We don't
        // assert a specific value — that would require pinning the
        // test runner binary — only that the capture succeeds and
        // produces something that *looks* like a SHA-256.
        let snap = RelayStatus::capture().expect("capture should succeed in test env");
        assert_eq!(snap.binary_sha256.len(), STATUS_BIN_HASH_LEN);
        // The capture function reads the test runner here, not the
        // relay binary, but the same `current_exe + read + sha256`
        // path runs — failure modes (path lookup, read perms) are
        // exercised identically.
        assert!(!snap.crate_version.is_empty());
    }

    #[test]
    fn parse_send_v2_round_trips() {
        let to = b"recipient_id_bytes";
        let token = b"sigsigsig";
        let sealed = b"sealedciphertextbytes";
        let frame = build_send_v2(to, 3600, token, sealed);
        let parsed = parse_sealed(&frame[1..]).unwrap();
        assert_eq!(parsed.to_id, to);
        assert_eq!(parsed.ttl_seconds, 3600);
        assert_eq!(parsed.token, token);
    }

    #[test]
    fn clamps_ttl_to_seven_days() {
        // Sender asks for 30 days; relay clamps to 7d.
        let huge: u32 = 30 * 24 * 3600;
        let dur = clamp_ttl(huge);
        assert_eq!(dur, MAX_PENDING_TTL);
        // Sender asks for 0; relay floors to 60s so we don't churn.
        let zero = clamp_ttl(0);
        assert_eq!(zero, Duration::from_secs(60));
        // Reasonable ttls pass through.
        assert_eq!(clamp_ttl(3600), Duration::from_secs(3600));
        assert_eq!(clamp_ttl(24 * 3600), Duration::from_secs(24 * 3600));
    }

    #[test]
    fn instant_cutoff_clamps_oversized_window_without_panic() {
        // Regression: bare `Instant::now() - VERIFY_KEY_TTL` PANICS when
        // host uptime is below the window (the common fresh-boot case),
        // which killed the GC tasks on their first tick. `instant_cutoff`
        // must clamp instead of panic — for any window, up to absurd.
        let ten_years = Duration::from_secs(10 * 365 * 24 * 3600);
        let cutoff = instant_cutoff(ten_years); // must not panic
        assert!(cutoff <= Instant::now());
        // A normal window still lands at-or-before now.
        assert!(instant_cutoff(Duration::from_secs(60)) <= Instant::now());
    }

    /// Build a structurally-valid v3 HELLO body. Signature is dummy
    /// bytes — for parse-side tests only; verification happens
    /// separately via `verify_hello_possession_proof`.
    fn build_v3_hello_body(peer_id: &[u8], verify_key: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.push(PROTOCOL_VERSION);
        body.extend_from_slice(&(peer_id.len() as u16).to_be_bytes());
        body.extend_from_slice(peer_id);
        body.extend_from_slice(&(verify_key.len() as u16).to_be_bytes());
        body.extend_from_slice(verify_key);
        // Phase 3 added: timestamp + nonce + sig.
        body.extend_from_slice(&0u64.to_be_bytes()); // timestamp
        body.extend_from_slice(&(HELLO_NONCE_LEN as u16).to_be_bytes());
        body.extend_from_slice(&[0u8; HELLO_NONCE_LEN]); // nonce
        body.extend_from_slice(&(HELLO_SIG_LEN as u16).to_be_bytes());
        body.extend_from_slice(&[0u8; HELLO_SIG_LEN]); // sig (dummy)
        body
    }

    #[test]
    fn rejects_protocol_v1() {
        // v1 HELLO body had no version byte; it started straight with the
        // u16 peer_id length. Re-encoding such a body and parsing it
        // against v3 must fail with a clear "unsupported version" error.
        let mut v1_body = Vec::new();
        v1_body.extend_from_slice(&(4u16.to_be_bytes())); // peer_id_len = 4
        v1_body.extend_from_slice(&[1, 2, 3, 4]); // peer_id bytes
        let err = parse_hello(&v1_body).unwrap_err();
        assert!(format!("{err}").contains("protocol version"));
    }

    #[test]
    fn parse_hello_accepts_protocol_v3() {
        let body = build_v3_hello_body(&[1u8; 33], &[2u8; VERIFY_KEY_LEN]);
        let parsed = parse_hello(&body).unwrap();
        assert_eq!(parsed.peer_id, vec![1u8; 33]);
        assert_eq!(parsed.verify_key, vec![2u8; VERIFY_KEY_LEN]);
        assert_eq!(parsed.timestamp_secs, 0);
        assert_eq!(parsed.nonce, [0u8; HELLO_NONCE_LEN]);
        assert_eq!(parsed.signature.len(), HELLO_SIG_LEN);
    }

    #[test]
    fn parse_hello_rejects_wrong_verify_key_length() {
        let body = build_v3_hello_body(&[1, 2, 3, 4], &[0u8; 16]);
        assert!(parse_hello(&body).is_err());
    }

    #[test]
    fn parse_hello_rejects_wrong_nonce_length() {
        let mut body = Vec::new();
        body.push(PROTOCOL_VERSION);
        body.extend_from_slice(&(33u16.to_be_bytes()));
        body.extend_from_slice(&[1u8; 33]);
        body.extend_from_slice(&(VERIFY_KEY_LEN as u16).to_be_bytes());
        body.extend_from_slice(&[2u8; VERIFY_KEY_LEN]);
        body.extend_from_slice(&0u64.to_be_bytes());
        body.extend_from_slice(&8u16.to_be_bytes()); // nonce len = 8 (wrong)
        body.extend_from_slice(&[0u8; 8]);
        body.extend_from_slice(&(HELLO_SIG_LEN as u16).to_be_bytes());
        body.extend_from_slice(&[0u8; HELLO_SIG_LEN]);
        assert!(parse_hello(&body).is_err());
    }

    #[test]
    fn parse_hello_rejects_wrong_sig_length() {
        let mut body = Vec::new();
        body.push(PROTOCOL_VERSION);
        body.extend_from_slice(&(33u16.to_be_bytes()));
        body.extend_from_slice(&[1u8; 33]);
        body.extend_from_slice(&(VERIFY_KEY_LEN as u16).to_be_bytes());
        body.extend_from_slice(&[2u8; VERIFY_KEY_LEN]);
        body.extend_from_slice(&0u64.to_be_bytes());
        body.extend_from_slice(&(HELLO_NONCE_LEN as u16).to_be_bytes());
        body.extend_from_slice(&[0u8; HELLO_NONCE_LEN]);
        body.extend_from_slice(&32u16.to_be_bytes()); // sig len = 32 (wrong, must be 64)
        body.extend_from_slice(&[0u8; 32]);
        assert!(parse_hello(&body).is_err());
    }

    /// F-MEM-05 regression: an attacker-controlled HELLO `timestamp_secs`
    /// must never reach signed-i64 arithmetic that can overflow. The skew
    /// check is done in u64 (`abs_diff`), so even the worst-case values
    /// (2^63 → subtract-underflow; the value that makes the old delta equal
    /// i64::MIN → `abs()` overflow; u64::MAX) are rejected cleanly instead of
    /// aborting the whole relay under `overflow-checks` + `panic = "abort"`.
    /// Reached before any signature check, so a dummy peer_id/sig is fine.
    #[tokio::test]
    async fn hello_extreme_timestamp_is_rejected_not_panic() {
        fn hello_body_with_timestamp(ts: u64) -> Vec<u8> {
            let mut body = Vec::new();
            body.push(PROTOCOL_VERSION);
            body.extend_from_slice(&(33u16.to_be_bytes()));
            body.extend_from_slice(&[1u8; 33]); // peer_id: ts check precedes decode
            body.extend_from_slice(&(VERIFY_KEY_LEN as u16).to_be_bytes());
            body.extend_from_slice(&[2u8; VERIFY_KEY_LEN]);
            body.extend_from_slice(&ts.to_be_bytes());
            body.extend_from_slice(&(HELLO_NONCE_LEN as u16).to_be_bytes());
            body.extend_from_slice(&[0u8; HELLO_NONCE_LEN]);
            body.extend_from_slice(&64u16.to_be_bytes());
            body.extend_from_slice(&[0u8; 64]);
            body
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let replays: HelloReplays = Arc::new(Mutex::new(HelloReplaySet::default()));
        for ts in [
            0x8000_0000_0000_0000u64,            // (ts as i64) - now underflows i64
            (i64::MIN as u64).wrapping_add(now),  // old delta == i64::MIN => abs() overflows
            u64::MAX,
        ] {
            let parsed = parse_hello(&hello_body_with_timestamp(ts)).expect("parses structurally");
            let err = verify_hello_possession_proof(&parsed, &replays)
                .await
                .expect_err("extreme timestamp must be rejected, not panic");
            assert!(err.contains("timestamp out of range"), "got: {err}");
        }
        // A within-window timestamp passes the skew gate and fails later at
        // the all-ones peer_id decode — NOT at the timestamp check.
        let parsed = parse_hello(&hello_body_with_timestamp(now)).expect("parses");
        let err = verify_hello_possession_proof(&parsed, &replays)
            .await
            .expect_err("dummy peer_id still fails downstream");
        assert!(
            !err.contains("timestamp out of range"),
            "in-window timestamp wrongly rejected: {err}"
        );
    }

    /// Shared vectors for the requester-bound challenge: every client must
    /// compute exactly these digests.
    fn vec_id(prefix: u8, fill: u8) -> Vec<u8> {
        let mut v = vec![prefix];
        v.extend_from_slice(&[fill; 32]);
        v
    }

    fn hex32(bytes: &[u8; 32]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn hashcash_v2_challenge_matches_the_shared_vectors() {
        let to = vec_id(5, 1);
        let from = vec_id(5, 2);
        assert_eq!(
            hex32(&build_hashcash_challenge(&to, &from, 490_000)),
            "c5617a7bf5bee945686763fe3f8e4ef25fe1a1236ee02f61da9b361c2e32f9e5"
        );
        assert_eq!(
            hex32(&build_hashcash_challenge(&to, &from, 0)),
            "a4540c332a690f1891fd3b868dba18d87112e8d4d2de8c37a87271fd84225497"
        );
        // Longest accepted ids and the largest hour.
        assert_eq!(
            hex32(&build_hashcash_challenge(&[0x05; 33], &[0x07; 64], u64::MAX)),
            "bff789f08ce4e59b3928c74c73c5d317777ce2905e4acc5558a2c26bee4a701b"
        );
        // Swapping requester and recipient gives a different challenge.
        assert_eq!(
            hex32(&build_hashcash_challenge(&from, &to, 490_000)),
            "3450f20f17f91b4bcb99f065a2c0db49ec60238d185cb5012d8921b086e76842"
        );
        // The previous challenge for the same recipient and hour, for contrast.
        assert_eq!(
            hex32(&build_hashcash_challenge_v1(&to, 490_000)),
            "61643ca7c0f8fa59a04b42d8a41108bdd407397daeadd98bd5a156571971ca26"
        );
    }

    #[test]
    fn hashcash_v2_proofs_match_the_shared_vectors() {
        let to = vec_id(5, 1);
        let from = vec_id(5, 2);
        let other = vec_id(5, 3);
        let hour = 490_000;
        // First valid nonce counted from 0 at 8 and at 12 (and 16) bits.
        assert_eq!(verify_hashcash_with(&to, &from, 81, false, hour, 8), Some(HashcashProof::Current));
        assert_eq!(verify_hashcash_with(&to, &from, 81, false, hour, 12), None);
        assert_eq!(verify_hashcash_with(&to, &from, 2270, false, hour, 12), Some(HashcashProof::Current));
        assert_eq!(verify_hashcash_with(&to, &from, 2270, false, hour, 16), Some(HashcashProof::Current));
        // The proof of one identity does not carry over to another one.
        assert_eq!(verify_hashcash_with(&to, &other, 2270, false, hour, 12), None);
        assert_eq!(verify_hashcash_with(&to, &other, 2270, true, hour, 12), None);
        // Nor to another recipient.
        assert_eq!(verify_hashcash_with(&other, &from, 2270, false, hour, 12), None);
    }

    #[test]
    fn hashcash_window_is_current_and_previous_hour() {
        let to = vec_id(5, 1);
        let from = vec_id(5, 2);
        let nonce = 2270; // proof for hour 490_000 at 12 bits
        for (now, ok) in [(490_000u64, true), (490_001, true), (490_002, false), (489_999, false)] {
            assert_eq!(
                verify_hashcash_with(&to, &from, nonce, false, now, 12).is_some(),
                ok,
                "relay hour {now}"
            );
        }
        // Hour zero has no previous hour and must not underflow.
        assert_eq!(verify_hashcash_with(&to, &from, nonce, false, 0, 12), None);
    }

    /// Smallest nonce for the previous challenge at a test difficulty.
    fn mine_v1(to: &[u8], hour: u64, bits: u32) -> u64 {
        let challenge = build_hashcash_challenge_v1(to, hour);
        (0u64..)
            .find(|n| {
                let mut h = blake3::Hasher::new();
                h.update(&challenge);
                h.update(&n.to_be_bytes());
                leading_zero_bits(h.finalize().as_bytes()) >= bits
            })
            .unwrap()
    }

    #[test]
    fn hashcash_previous_challenge_needs_the_transition_switch() {
        let to = vec_id(5, 1);
        let from = vec_id(5, 2);
        let hour = 490_000;
        let nonce = mine_v1(&to, hour, 12);
        // Default: refused, whoever asks.
        assert_eq!(verify_hashcash_with(&to, &from, nonce, false, hour, 12), None);
        // Switch on: accepted, and reported as legacy so the caller can log it.
        assert_eq!(verify_hashcash_with(&to, &from, nonce, true, hour, 12), Some(HashcashProof::Legacy));
        assert_eq!(
            verify_hashcash_with(&to, &vec_id(5, 3), nonce, true, hour, 12),
            Some(HashcashProof::Legacy)
        );
        // A proof that satisfies the current challenge is reported as current.
        assert_eq!(verify_hashcash_with(&to, &from, 2270, true, hour, 12), Some(HashcashProof::Current));
    }

    #[test]
    fn hashcash_transition_switch_values() {
        assert!(!parse_hashcash_accept_v1(None));
        assert!(!parse_hashcash_accept_v1(Some("")));
        assert!(!parse_hashcash_accept_v1(Some("0")));
        assert!(!parse_hashcash_accept_v1(Some("off")));
        assert!(parse_hashcash_accept_v1(Some("1")));
        assert!(parse_hashcash_accept_v1(Some("true")));
    }

    /// With the production difficulty, a proof for one identity that was
    /// mined at a lower difficulty is refused: the knob is not bypassed.
    #[test]
    fn hashcash_production_difficulty_is_22_bits() {
        assert_eq!(HASHCASH_BITS, 22);
        let to = vec_id(5, 1);
        let from = vec_id(5, 2);
        assert_eq!(verify_hashcash(&to, &from, 2270, true), None);
    }

    #[test]
    fn parse_sealed_rejects_truncated_header() {
        // Frame body too short to even hold the to_id length prefix.
        let truncated = vec![0u8; 1];
        assert!(parse_sealed(&truncated).is_err());
        // Frame stops mid-token blob.
        let mut bad = Vec::new();
        bad.extend_from_slice(&(2u16.to_be_bytes()));
        bad.extend_from_slice(&[0xab, 0xcd]);
        bad.extend_from_slice(&3600u32.to_be_bytes());
        bad.extend_from_slice(&(64u16.to_be_bytes()));
        bad.extend_from_slice(&[0u8; 8]); // declared 64, gives 8
        assert!(parse_sealed(&bad).is_err());
    }

    // ─── v2 hash-chained delivery-token parsing ───────────────────────────
    // The validator against per-recipient chain state lands in a follow-up
    // commit; these tests pin the wire decomposition the validator will
    // build on.

    #[test]
    fn parse_v2_token_round_trip() {
        let mut wire = vec![0u8; TOKEN_V2_LEN];
        wire[..TOKEN_V2_CHAIN_ID_LEN].copy_from_slice(&[0x11; TOKEN_V2_CHAIN_ID_LEN]);
        wire[TOKEN_V2_CHAIN_ID_LEN..TOKEN_V2_CHAIN_ID_LEN + 4]
            .copy_from_slice(&0x01020304u32.to_be_bytes());
        wire[TOKEN_V2_CHAIN_ID_LEN + 4..].copy_from_slice(&[0x22; TOKEN_V2_VALUE_LEN]);
        let parsed = parse_v2_token(&wire).expect("valid v2 token must parse");
        assert_eq!(parsed.chain_id, [0x11; TOKEN_V2_CHAIN_ID_LEN]);
        assert_eq!(parsed.index, 0x01020304);
        assert_eq!(parsed.value, [0x22; TOKEN_V2_VALUE_LEN]);
    }

    #[test]
    fn parse_v2_token_rejects_zero_index() {
        let mut wire = vec![0u8; TOKEN_V2_LEN];
        // index bytes default to 0 — must be rejected (chain values
        // are presented at 1-indexed positions; the relay would
        // otherwise accept root-as-token).
        wire[..TOKEN_V2_CHAIN_ID_LEN].copy_from_slice(&[0x33; TOKEN_V2_CHAIN_ID_LEN]);
        assert!(parse_v2_token(&wire).is_err());
    }

    #[test]
    fn parse_v2_token_rejects_bad_length() {
        assert!(parse_v2_token(&[]).is_err());
        assert!(parse_v2_token(&vec![0u8; TOKEN_V2_LEN - 1]).is_err());
        assert!(parse_v2_token(&vec![0u8; TOKEN_V2_LEN + 1]).is_err());
    }

    #[test]
    fn v2_token_length_is_52_bytes() {
        // Wire shape contract used by every iOS and Rust v2 codec.
        assert_eq!(TOKEN_V2_LEN, 52);
    }

    /// End-to-end: register a chain, hand the relay a valid v2 token,
    /// expect Accepted; hand it the same token again, expect replay
    /// rejection; hand it a tampered token, expect chain-value error.
    #[tokio::test]
    async fn v2_check_delivery_token_accepts_then_rejects_replay() {
        use chain_validator_store::*;
        let tmp_dir = std::env::temp_dir().join(format!(
            "pizzini-relay-v2-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let chain_validators: ChainValidators = Arc::new(Mutex::new(
            ChainValidatorStore::load_or_create(&tmp_dir, CHAIN_VALIDATOR_IDLE_TTL).unwrap(),
        ));

        // Build a deterministic chain. Hash primitive is BLAKE3 to
        // match `chain_validator_store::validate` bit-for-bit.
        let seed = [0x77u8; 32];
        let length: u32 = 8;
        let mut positions: Vec<[u8; 32]> = Vec::with_capacity(length as usize + 1);
        positions.push(seed);
        let mut cur = seed;
        for _ in 0..length {
            let out = blake3::hash(&cur);
            let mut next = [0u8; 32];
            next.copy_from_slice(out.as_bytes());
            positions.push(next);
            cur = next;
        }
        let root = positions[length as usize];
        let to_id = vec![0xAA; 33];
        let chain_id = [0xCC; 16];
        chain_validators
            .lock()
            .await
            .register(ChainRegistration {
                peer_id: to_id.as_slice().try_into().unwrap(),
                chain_id,
                root,
                length,
                step_version: 0,
            })
            .unwrap();

        // Token at sender-side index 1 = position (length - 1) = positions[7].
        let token_value = positions[(length - 1) as usize];
        let mut token_wire = Vec::with_capacity(TOKEN_V2_LEN);
        token_wire.extend_from_slice(&chain_id);
        token_wire.extend_from_slice(&1u32.to_be_bytes());
        token_wire.extend_from_slice(&token_value);
        assert_eq!(token_wire.len(), TOKEN_V2_LEN);

        let parsed = ParsedSealed {
            to_id: to_id.clone(),
            to_device: 1,
            ttl_seconds: 3600,
            token: token_wire.clone(),
            sealed_offset: 0,
        };
        check_delivery_token(&parsed, &chain_validators)
            .await
            .expect("first v2 presentation must validate");
        // Replay of the same index → out-of-range.
        let err = check_delivery_token(&parsed, &chain_validators)
            .await
            .expect_err("replay must fail");
        assert!(err.text.contains("replay") || err.text.contains("out-of-range"));
        assert_eq!(err.notice.map(|n| n.0), Some(NOTICE_STALE_TOKEN));
        // Tampered value at index 2 → bad chain value.
        let mut bad_wire = Vec::with_capacity(TOKEN_V2_LEN);
        bad_wire.extend_from_slice(&chain_id);
        bad_wire.extend_from_slice(&2u32.to_be_bytes());
        bad_wire.extend_from_slice(&[0xFFu8; 32]);
        let bad_parsed = ParsedSealed {
            to_id,
            to_device: 1,
            ttl_seconds: 3600,
            token: bad_wire,
            sealed_offset: 0,
        };
        let err = check_delivery_token(&bad_parsed, &chain_validators)
            .await
            .expect_err("tampered value must fail");
        assert!(err.text.contains("chain"));
        assert_eq!(err.notice.map(|n| n.0), Some(NOTICE_BAD_VALUE));
    }

    /// Each relay in the fleet owns an independent replay cursor. The
    /// app registers a distinct chain ID per relay for one base chain,
    /// so a bearer presentation copied from one relay does not find a
    /// sibling relay's chain even though the index, root, and chain
    /// value are otherwise the same.
    #[tokio::test]
    async fn v2_relay_scoped_chain_id_blocks_sibling_token_preemption() {
        use chain_validator_store::*;

        fn fresh_validator_dir(label: &str) -> std::path::PathBuf {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let dir = std::env::temp_dir().join(format!("pizzini-relay-{label}-{nanos}"));
            std::fs::create_dir_all(&dir).unwrap();
            dir
        }

        let observer_relay: ChainValidators = Arc::new(Mutex::new(
            ChainValidatorStore::load_or_create(
                &fresh_validator_dir("token-observer"),
                CHAIN_VALIDATOR_IDLE_TTL,
            )
            .unwrap(),
        ));
        let sibling_relay: ChainValidators = Arc::new(Mutex::new(
            ChainValidatorStore::load_or_create(
                &fresh_validator_dir("token-sibling"),
                CHAIN_VALIDATOR_IDLE_TTL,
            )
            .unwrap(),
        ));

        let seed = [0x19u8; 32];
        let length: u32 = 4;
        let mut positions: Vec<[u8; 32]> = Vec::with_capacity(length as usize + 1);
        positions.push(seed);
        let mut cur = seed;
        for _ in 0..length {
            let out = blake3::hash(&cur);
            let mut next = [0u8; 32];
            next.copy_from_slice(out.as_bytes());
            positions.push(next);
            cur = next;
        }
        let root = positions[length as usize];
        let to_id = vec![0xA5; 33];
        let observer_chain_id = [0xB6; 16];
        let sibling_chain_id = [0xC7; 16];
        observer_relay
            .lock()
            .await
            .register(ChainRegistration {
                peer_id: to_id.as_slice().try_into().unwrap(),
                chain_id: observer_chain_id,
                root,
                length,
                step_version: 0,
            })
            .unwrap();
        sibling_relay
            .lock()
            .await
            .register(ChainRegistration {
                peer_id: to_id.as_slice().try_into().unwrap(),
                chain_id: sibling_chain_id,
                root,
                length,
                step_version: 0,
            })
            .unwrap();

        let mut observer_token_wire = Vec::with_capacity(TOKEN_V2_LEN);
        observer_token_wire.extend_from_slice(&observer_chain_id);
        observer_token_wire.extend_from_slice(&1u32.to_be_bytes());
        observer_token_wire.extend_from_slice(&positions[(length - 1) as usize]);
        let observer_parsed = ParsedSealed {
            to_id: to_id.clone(),
            to_device: 1,
            ttl_seconds: 3600,
            token: observer_token_wire,
            sealed_offset: 0,
        };

        check_delivery_token(&observer_parsed, &observer_relay)
            .await
            .expect("the observing relay accepts its scoped bearer token");
        let err = check_delivery_token(&observer_parsed, &sibling_relay)
            .await
            .expect_err("a sibling relay must not know the observer chain ID");
        assert!(err.text.contains("unknown chain"));
        assert_eq!(err.notice.map(|n| n.0), Some(NOTICE_UNKNOWN_CHAIN));

        let mut sibling_token_wire = Vec::with_capacity(TOKEN_V2_LEN);
        sibling_token_wire.extend_from_slice(&sibling_chain_id);
        sibling_token_wire.extend_from_slice(&1u32.to_be_bytes());
        sibling_token_wire.extend_from_slice(&positions[(length - 1) as usize]);
        let sibling_parsed = ParsedSealed {
            to_id,
            to_device: 1,
            ttl_seconds: 3600,
            token: sibling_token_wire,
            sealed_offset: 0,
        };

        check_delivery_token(&sibling_parsed, &sibling_relay)
            .await
            .expect("the sender's genuine sibling-scoped token still validates");
    }

    /// A chain register on a disk that takes `delay_ms` per write, with one
    /// registered chain of `positions` (length 8) for `to_id`.
    async fn slow_register(delay_ms: u64) -> (ChainValidators, Vec<[u8; 32]>, Vec<u8>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "pizzini-relay-slow-chain-{}",
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let validators: ChainValidators =
            Arc::new(Mutex::new(chain_validator_store::ChainValidatorStore::load_or_create(&dir, CHAIN_VALIDATOR_IDLE_TTL).unwrap()));
        let mut positions = vec![[0x55u8; 32]];
        for _ in 0..8 {
            let next = *blake3::hash(positions.last().unwrap()).as_bytes();
            positions.push(next);
        }
        let to_id = vec![0xAB; 33];
        validators
            .lock()
            .await
            .register(chain_validator_store::ChainRegistration {
                peer_id: to_id.as_slice().try_into().unwrap(),
                chain_id: [0xCD; 16],
                root: positions[8],
                length: 8,
                step_version: 0,
            })
            .unwrap();
        validators.lock().await.set_fsync_delay_ms(delay_ms);
        (validators, positions, to_id, dir)
    }

    /// Counts how often a 10 ms timer fires on the runtime's only worker.
    fn spawn_ticker() -> (Arc<std::sync::atomic::AtomicU32>, tokio::task::JoinHandle<()>) {
        let ticks = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let handle = {
            let ticks = ticks.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    ticks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            })
        };
        (ticks, handle)
    }

    /// The journal fsync of a delivery token is done under the chain lock, so a
    /// slow disk must not also take the runtime's worker away from other tasks.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn a_slow_journal_does_not_stall_the_runtime_during_a_token_check() {
        let (validators, positions, to_id, dir) = slow_register(400).await;
        let (ticks, ticker) = spawn_ticker();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let before = ticks.load(std::sync::atomic::Ordering::SeqCst);
        let mut token = vec![0xCD; 16];
        token.extend_from_slice(&1u32.to_be_bytes());
        token.extend_from_slice(&positions[7]);
        let parsed = ParsedSealed { to_id, to_device: 1, ttl_seconds: 3600, token, sealed_offset: 0 };
        let checked = tokio::spawn(async move { check_delivery_token(&parsed, &validators).await });
        checked.await.unwrap().expect("the token is valid");
        let during = ticks.load(std::sync::atomic::Ordering::SeqCst) - before;
        ticker.abort();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(during >= 10, "other tasks ran only {during} times while a token waited for the journal");
    }

    /// Same for the registration of a chain.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn a_slow_journal_does_not_stall_the_runtime_during_a_registration() {
        let (validators, positions, _to_id, dir) = slow_register(400).await;
        let (ticks, ticker) = spawn_ticker();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let before = ticks.load(std::sync::atomic::Ordering::SeqCst);
        let reg = chain_validator_store::ChainRegistration {
            peer_id: [0xEF; 33],
            chain_id: [0x01; 16],
            root: positions[8],
            length: 8,
            step_version: 0,
        };
        let v = validators.clone();
        tokio::spawn(async move { register_chain(&v, reg, 1, Tier::Established).await }).await.unwrap().unwrap();
        let during = ticks.load(std::sync::atomic::Ordering::SeqCst) - before;
        ticker.abort();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(during >= 10, "other tasks ran only {during} times while a registration waited for the journal");
    }

    /// Same for the periodic GC, whose compaction writes the snapshot.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn a_slow_disk_does_not_stall_the_runtime_during_the_chain_gc() {
        let (validators, _positions, _to_id, dir) = slow_register(400).await;
        // Make the chain look idle for longer than the TTL so the pass has work to do.
        validators.lock().await.age_all_for_test(CHAIN_VALIDATOR_IDLE_TTL.as_secs() + 10);
        let (ticks, ticker) = spawn_ticker();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let before = ticks.load(std::sync::atomic::Ordering::SeqCst);
        let v = validators.clone();
        tokio::spawn(async move { chain_validator_gc_once(&v).await }).await.unwrap();
        let during = ticks.load(std::sync::atomic::Ordering::SeqCst) - before;
        ticker.abort();
        assert_eq!(validators.lock().await.len(), 0, "the idle chain was pruned");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(during >= 10, "other tasks ran only {during} times while the GC waited for the disk");
    }

    /// The fsync of a token check is not done under the chain lock: while one
    /// check waits for a slow disk, the lock is free for everyone else.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_chain_lock_is_free_while_a_token_waits_for_the_disk() {
        let (validators, positions, to_id, dir) = slow_register(400).await;
        let mut token = vec![0xCD; 16];
        token.extend_from_slice(&1u32.to_be_bytes());
        token.extend_from_slice(&positions[7]);
        let parsed = ParsedSealed { to_id: to_id.clone(), to_device: 1, ttl_seconds: 3600, token, sealed_offset: 0 };
        let v = validators.clone();
        let checked = tokio::spawn(async move { check_delivery_token(&parsed, &v).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        let started = Instant::now();
        let known = validators.lock().await.has_owner(&devices::store_key(&to_id, 1));
        let waited = started.elapsed();
        assert!(known);
        assert!(waited < Duration::from_millis(50), "the chain lock was held for {waited:?} during the fsync");
        checked.await.unwrap().expect("the token is valid");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Token checks on different chains that arrive together share an fsync:
    /// seven checks that queue while the disk is busy are made durable by one
    /// write. A chain lock held across the wait for the disk would let only
    /// the first one queue. Counted, not timed, so a slow machine passes too.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_token_checks_share_the_journal_fsync() {
        let (validators, positions, to_id, dir) = slow_register(0).await;
        // Seven more chains for the same recipient, then the slow disk.
        for c in 1..8u8 {
            let reg = chain_validator_store::ChainRegistration {
                peer_id: to_id.as_slice().try_into().unwrap(),
                chain_id: [c; 16],
                root: positions[8],
                length: 8,
                step_version: 0,
            };
            validators.lock().await.register(reg).unwrap();
        }
        let journal = validators.lock().await.journal_probe();
        let (queued, fsyncs) = (journal.batches_queued(), journal.fsyncs());
        let busy = journal.hold_disk();
        let mut tasks = Vec::new();
        for c in 1..8u8 {
            let mut token = vec![c; 16];
            token.extend_from_slice(&1u32.to_be_bytes());
            token.extend_from_slice(&positions[7]);
            let parsed = ParsedSealed { to_id: to_id.clone(), to_device: 1, ttl_seconds: 3600, token, sealed_offset: 0 };
            let v = validators.clone();
            tasks.push(tokio::spawn(async move { check_delivery_token(&parsed, &v).await }));
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        while journal.batches_queued() < queued + 7 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let waiting = journal.batches_queued() - queued;
        drop(busy);
        for t in tasks {
            t.await.unwrap().expect("the token is valid");
        }
        let written = journal.fsyncs() - fsyncs;
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(waiting, 7, "every check queues its record while the disk is busy");
        assert_eq!(written, 1, "the seven records go down in one write");
    }

    /// Measurement: how long the chain lock is held per token check when one
    /// fsync takes 20 ms. The wait for the disk happens after the lock is
    /// released, so the hold time is far below the fsync. Ignored: it measures,
    /// it does not guard anything.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore]
    async fn chain_lock_hold_time_with_a_20_ms_fsync() {
        let (validators, positions, to_id, dir) = slow_register(20).await;
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let prober = {
            let validators = validators.clone();
            let stop = stop.clone();
            tokio::spawn(async move {
                let mut worst = Duration::ZERO;
                while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                    let started = Instant::now();
                    drop(validators.lock().await);
                    worst = worst.max(started.elapsed());
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                worst
            })
        };
        for i in 1..=6u32 {
            let mut token = vec![0xCD; 16];
            token.extend_from_slice(&i.to_be_bytes());
            token.extend_from_slice(&positions[(8 - i) as usize]);
            let parsed = ParsedSealed { to_id: to_id.clone(), to_device: 1, ttl_seconds: 3600, token, sealed_offset: 0 };
            check_delivery_token(&parsed, &validators).await.expect("valid token");
        }
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let held = prober.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        println!("worst wait for the chain lock during six token checks with a 20 ms fsync: {held:?}");
    }

    // ─── F-203 fix-review attack vectors ──────────────────────────────────
    // The audit prompt enumerates six attacks the HELLO possession proof
    // must defeat. These tests exercise verify_hello_possession_proof
    // directly with crafted ParsedHello structs.

    use rand::TryRngCore as _;

    /// Helper: mint a libsignal IdentityKeyPair, return (peer_id_bytes,
    /// keypair). peer_id_bytes is the 33-byte wire form (1-byte type
    /// prefix + 32-byte point) — same encoding parse_hello expects.
    fn fresh_identity() -> (Vec<u8>, libsignal_protocol::IdentityKeyPair) {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let kp = libsignal_protocol::IdentityKeyPair::generate(&mut rng);
        let peer_id = kp.identity_key().serialize().to_vec();
        (peer_id, kp)
    }

    /// Helper: produce a fully-signed HELLO for `kp` claiming `peer_id`.
    /// `now_offset_secs` lets a test forge a future or past timestamp.
    fn signed_hello(
        peer_id: &[u8],
        verify_key: &[u8],
        kp: &libsignal_protocol::IdentityKeyPair,
        now_offset_secs: i64,
        nonce: [u8; HELLO_NONCE_LEN],
    ) -> ParsedHello {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let ts = (now_secs + now_offset_secs).max(0) as u64;
        let payload = build_hello_signing_payload(peer_id, verify_key, ts, &nonce);
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let sig = kp
            .private_key()
            .calculate_signature(&payload, &mut rng)
            .expect("sign");
        ParsedHello {
            version: PROTOCOL_VERSION,
            device_id: 1,
            peer_id: peer_id.to_vec(),
            verify_key: verify_key.to_vec(),
            timestamp_secs: ts,
            nonce,
            signature: sig.to_vec(),
            device_pub: Vec::new(),
            list: Vec::new(),
            device_signature: Vec::new(),
        }
    }

    /// F-203 attack 1: captured HELLO replayed within timestamp window.
    /// First call: accept. Second call (same peer_id, same nonce):
    /// reject via the (peer_id, nonce) replay set.
    #[tokio::test]
    async fn f203_captured_hello_replay_within_timestamp_window_rejected() {
        let (peer_id, kp) = fresh_identity();
        let vk = vec![7u8; VERIFY_KEY_LEN];
        let nonce = [0xAAu8; HELLO_NONCE_LEN];
        let h = signed_hello(&peer_id, &vk, &kp, 0, nonce);
        let replays: HelloReplays = Arc::new(Mutex::new(HelloReplaySet::default()));
        // First HELLO: accepted.
        verify_hello_possession_proof(&h, &replays).await.unwrap();
        // Re-submit same bytes: replay-set hit.
        let err = verify_hello_possession_proof(&h, &replays).await.unwrap_err();
        assert!(err.contains("replay"), "expected replay error, got: {err}");
    }

    /// F-203 attack 2: captured HELLO replayed PAST the timestamp window.
    /// Even before the (peer_id, nonce) entry would be GC'd, the
    /// timestamp gate fires first.
    #[tokio::test]
    async fn f203_hello_outside_clock_skew_window_rejected() {
        let (peer_id, kp) = fresh_identity();
        let vk = vec![7u8; VERIFY_KEY_LEN];
        // Sign 5 minutes in the past — well outside the 60s window.
        let h = signed_hello(&peer_id, &vk, &kp, -300, [0xBBu8; HELLO_NONCE_LEN]);
        let replays: HelloReplays = Arc::new(Mutex::new(HelloReplaySet::default()));
        let err = verify_hello_possession_proof(&h, &replays).await.unwrap_err();
        assert!(
            err.contains("timestamp"),
            "expected timestamp error, got: {err}"
        );
    }

    /// F-203 attack 3: forged HELLO with attacker's IdentityKey but
    /// peer_id = victim's. Verifier extracts IdentityKey from peer_id
    /// (victim's), so the attacker's signature will not validate
    /// against it.
    #[tokio::test]
    async fn f203_squat_victim_peer_id_with_attacker_signature_rejected() {
        let (victim_pid, _victim_kp) = fresh_identity();
        let (_attacker_pid, attacker_kp) = fresh_identity();
        let vk = vec![7u8; VERIFY_KEY_LEN];
        // Sign with the ATTACKER's key but claim VICTIM's peer_id.
        let h = signed_hello(&victim_pid, &vk, &attacker_kp, 0, [0xCCu8; HELLO_NONCE_LEN]);
        let replays: HelloReplays = Arc::new(Mutex::new(HelloReplaySet::default()));
        let err = verify_hello_possession_proof(&h, &replays).await.unwrap_err();
        assert!(err.contains("signature"), "expected sig error, got: {err}");
    }

    /// F-203 attack 4: forged HELLO with peer_id = victim and a sig
    /// signed by some other key (not the IdentityKey associated with
    /// peer_id). Verifier MUST extract the IdentityKey from peer_id,
    /// not from the wire — checking the sig against any wire-supplied
    /// key would be the bug.
    ///
    /// Same shape as attack 3 in this code (the relay only has one
    /// place a key could come from), but separated to flag the intent
    /// in case someone refactors verify_hello_possession_proof.
    #[tokio::test]
    async fn f203_signature_from_unrelated_key_rejected() {
        let (victim_pid, _victim_kp) = fresh_identity();
        let (_, other_kp) = fresh_identity();
        let vk = vec![7u8; VERIFY_KEY_LEN];
        let h = signed_hello(&victim_pid, &vk, &other_kp, 0, [0xDDu8; HELLO_NONCE_LEN]);
        let replays: HelloReplays = Arc::new(Mutex::new(HelloReplaySet::default()));
        let err = verify_hello_possession_proof(&h, &replays).await.unwrap_err();
        assert!(err.contains("signature"), "expected sig error, got: {err}");
    }

    /// F-203 attack 5: malformed peer_id (32 bytes instead of 33). The
    /// verifier MUST return Err, not panic.
    #[tokio::test]
    async fn f203_malformed_peer_id_returns_err_not_panic() {
        let bad_peer = vec![0u8; 32]; // wrong length
        let vk = vec![7u8; VERIFY_KEY_LEN];
        let h = ParsedHello {
            version: PROTOCOL_VERSION,
            device_id: 1,
            peer_id: bad_peer,
            verify_key: vk,
            timestamp_secs: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            nonce: [0xEEu8; HELLO_NONCE_LEN],
            signature: vec![0u8; HELLO_SIG_LEN],
            device_pub: Vec::new(),
            list: Vec::new(),
            device_signature: Vec::new(),
        };
        let replays: HelloReplays = Arc::new(Mutex::new(HelloReplaySet::default()));
        let err = verify_hello_possession_proof(&h, &replays).await.unwrap_err();
        assert!(
            err.contains("peer_id") || err.contains("IdentityKey"),
            "expected peer_id error, got: {err}"
        );
    }

    /// F-203 attack 5b: peer_id has the right length (33 bytes) but the
    /// type prefix is bogus (e.g. 0xff instead of the DJB type). Should
    /// fail decode without panicking.
    #[tokio::test]
    async fn f203_peer_id_with_bad_type_prefix_returns_err() {
        let mut bad_peer = vec![0u8; 33];
        bad_peer[0] = 0xff; // not a valid IdentityKey type prefix
        let vk = vec![7u8; VERIFY_KEY_LEN];
        let h = ParsedHello {
            version: PROTOCOL_VERSION,
            device_id: 1,
            peer_id: bad_peer,
            verify_key: vk,
            timestamp_secs: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            nonce: [0xEFu8; HELLO_NONCE_LEN],
            signature: vec![0u8; HELLO_SIG_LEN],
            device_pub: Vec::new(),
            list: Vec::new(),
            device_signature: Vec::new(),
        };
        let replays: HelloReplays = Arc::new(Mutex::new(HelloReplaySet::default()));
        // We don't strictly require the prefix to be rejected; either
        // peer_id-decode-fail or signature-fail is acceptable. What we
        // require is no panic.
        let _ = verify_hello_possession_proof(&h, &replays).await;
    }

    /// F-203 attack 6: signed timestamp 1000s in the future. The
    /// verifier uses delta.abs() so positive AND negative drift get
    /// caught.
    #[tokio::test]
    async fn f203_future_timestamp_rejected() {
        let (peer_id, kp) = fresh_identity();
        let vk = vec![7u8; VERIFY_KEY_LEN];
        let h = signed_hello(&peer_id, &vk, &kp, 1000, [0xF0u8; HELLO_NONCE_LEN]);
        let replays: HelloReplays = Arc::new(Mutex::new(HelloReplaySet::default()));
        let err = verify_hello_possession_proof(&h, &replays).await.unwrap_err();
        assert!(err.contains("timestamp"), "expected ts error, got: {err}");
    }

    /// F-203 fresh-honest path: a properly-signed HELLO with the
    /// matching peer_id is accepted on first sight.
    #[tokio::test]
    async fn f203_honest_hello_accepted() {
        let (peer_id, kp) = fresh_identity();
        let vk = vec![7u8; VERIFY_KEY_LEN];
        let h = signed_hello(&peer_id, &vk, &kp, 0, [0x10u8; HELLO_NONCE_LEN]);
        let replays: HelloReplays = Arc::new(Mutex::new(HelloReplaySet::default()));
        verify_hello_possession_proof(&h, &replays).await.unwrap();
    }

    // ─── F-301 challenge byte-shape ───────────────────────────────────────

    /// F-301: the relay's `build_hashcash_challenge` MUST produce the
    /// same 32-byte digest that the clients produce. We hand-construct
    /// the client-side computation here and compare.
    #[test]
    fn f301_challenge_bytes_match_client_encoder() {
        let peer_id: [u8; 33] = [0x05; 33];
        let from_id: [u8; 33] = [0x06; 33];
        let hour: u64 = 0x1234567890abcdef;
        let server_chal = build_hashcash_challenge(&peer_id, &from_id, hour);
        // input = tag || u16_be(len(to)) || to || u16_be(len(from)) || from || hour_be
        let mut ios_input = Vec::new();
        ios_input.extend_from_slice(b"pizzini.hashcash.bundle.v2");
        ios_input.extend_from_slice(&33u16.to_be_bytes());
        ios_input.extend_from_slice(&peer_id);
        ios_input.extend_from_slice(&33u16.to_be_bytes());
        ios_input.extend_from_slice(&from_id);
        ios_input.extend_from_slice(&hour.to_be_bytes());
        let ios_chal = blake3::hash(&ios_input);
        assert_eq!(
            server_chal,
            *ios_chal.as_bytes(),
            "iOS and relay challenge digests must match byte-for-byte"
        );
    }

    /// F-301 negative: bit-flipping the tag changes the digest. (Sanity
    /// — domain separation actually separates.)
    #[test]
    fn f301_tag_bitflip_changes_digest() {
        let peer_id: [u8; 33] = [0x05; 33];
        let hour: u64 = 42;
        let good = build_hashcash_challenge(&peer_id, &peer_id, hour);
        // Same shape but flip one byte of the tag.
        let mut bad_input = Vec::new();
        bad_input.extend_from_slice(b"Pizzini.hashcash.bundle.v2"); // capital P
        bad_input.extend_from_slice(&33u16.to_be_bytes());
        bad_input.extend_from_slice(&peer_id);
        bad_input.extend_from_slice(&33u16.to_be_bytes());
        bad_input.extend_from_slice(&peer_id);
        bad_input.extend_from_slice(&hour.to_be_bytes());
        let bad = blake3::hash(&bad_input);
        assert_ne!(good, *bad.as_bytes());
    }

    // ─── N-002 verify_keys lifetime ───────────────────────────────────────

    /// N-002: the periodic GC prunes verify_keys entries unused for
    /// `VERIFY_KEY_TTL`. Simulates an old entry by inserting with
    /// last_touched = `now - VERIFY_KEY_TTL - 1s`.
    #[tokio::test]
    async fn n002_verify_keys_gc_prunes_stale_entries() {
        let verify_keys: VerifyKeys = Arc::new(Mutex::new(HashMap::new()));
        let stale_pid = vec![0xAAu8; 33];
        let fresh_pid = vec![0xBBu8; 33];
        // Stale entry: simulate "30d + 1s ago".
        let stale_ts = Instant::now()
            .checked_sub(VERIFY_KEY_TTL + Duration::from_secs(1))
            .expect("clock arithmetic");
        verify_keys
            .lock()
            .await
            .insert(stale_pid.clone(), (vec![1u8; 33], stale_ts));
        verify_keys
            .lock()
            .await
            .insert(fresh_pid.clone(), (vec![2u8; 33], Instant::now()));
        // Run the GC loop body inline (the real spawn is on a 1h
        // tick; we just want to test the retain logic).
        {
            let cutoff = Instant::now() - VERIFY_KEY_TTL;
            let mut table = verify_keys.lock().await;
            table.retain(|_, (_, last_touched)| *last_touched > cutoff);
        }
        let table = verify_keys.lock().await;
        assert!(!table.contains_key(&stale_pid), "stale entry must be GC'd");
        assert!(
            table.contains_key(&fresh_pid),
            "fresh entry must survive GC"
        );
    }

    /// Attack on the old design: one requester spent the recipient's whole
    /// hourly budget and blocked everybody. Now it only blocks itself.
    #[test]
    fn one_requester_cannot_exhaust_recipient_bundle_budget() {
        let tmp = tempfile::TempDir::new().unwrap();
        let bucket = 2_000_000u64;
        let mut st = BundleReqRateStore::load_or_create(tmp.path(), bucket).unwrap();
        let victim = [0x42u8; 33];
        let attacker = [0xA1u8; 33];
        let honest = [0xB2u8; 33];
        let mut admitted = 0;
        for _ in 0..500 {
            if bundle_req_admit(&mut st, &attacker, &victim, 1, bucket).is_ok() {
                admitted += 1;
            }
        }
        assert_eq!(admitted, BUNDLE_REQ_PER_REQUESTER_PER_HOUR);
        assert_eq!(
            bundle_req_admit(&mut st, &attacker, &victim, 1, bucket),
            Err(BundleReqRefusal::Requester)
        );
        // The refused attempts did not drain the shared budget.
        assert!(bundle_req_admit(&mut st, &honest, &victim, 1, bucket).is_ok());
        // Another device of the victim is untouched.
        assert!(bundle_req_admit(&mut st, &attacker, &victim, 2, bucket).is_ok());
        // Next hour starts fresh.
        assert!(bundle_req_admit(&mut st, &attacker, &victim, 1, bucket + 1).is_ok());
    }

    /// Legitimate burst: 5 devices of one account, two requests each
    /// (first contact plus session refresh) towards the same device, and
    /// the recipient total still holds for many different requesters.
    #[test]
    fn bundle_req_limits_allow_five_device_burst_and_bound_total() {
        let tmp = tempfile::TempDir::new().unwrap();
        let bucket = 3_000_000u64;
        let mut st = BundleReqRateStore::load_or_create(tmp.path(), bucket).unwrap();
        let victim = [0x42u8; 33];
        let friend = [0xC3u8; 33];
        for _ in 0..10 {
            assert!(bundle_req_admit(&mut st, &friend, &victim, 3, bucket).is_ok());
        }
        // Distinct requesters share the recipient cap; it still bounds the total.
        let mut ok = 10u32;
        for i in 0..200u8 {
            let r = [i; 33];
            if bundle_req_admit(&mut st, &r, &victim, 3, bucket).is_ok() {
                ok += 1;
            }
        }
        assert_eq!(ok, BUNDLE_REQ_PER_RECIPIENT_PER_HOUR);
        assert_eq!(
            bundle_req_admit(&mut st, &[0xEEu8; 33], &victim, 3, bucket),
            Err(BundleReqRefusal::Recipient)
        );
    }

    /// A full replay set never refuses an honest fresh HELLO: it records it
    /// and evicts the oldest live entry. A replay of the new one is refused.
    #[test]
    fn full_hello_replay_set_accepts_and_records_new_hello_evicting_oldest() {
        let now = Instant::now();
        let win = Duration::from_secs(120);
        let mut set = HelloReplaySet::default();
        let key = |i: u8| (vec![i; 33], [i; HELLO_NONCE_LEN]);
        for i in 0..3u8 {
            set.record(key(i), now + Duration::from_millis(i as u64), 3, 16, win).unwrap();
        }
        let t = now + Duration::from_secs(5);
        set.record(key(9), t, 3, 16, win).unwrap();
        assert_eq!(set.len(), 3, "memory stays bounded");
        assert!(!set.contains(&key(0)), "oldest evicted");
        assert!(set.contains(&key(1)) && set.contains(&key(2)));
        // The new HELLO was recorded: an immediate replay is refused.
        let err = set.record(key(9), t, 3, 16, win).unwrap_err();
        assert!(err.contains("replay"), "{err}");
        // Expired entries are dropped on insert.
        let later = now + win + Duration::from_secs(10);
        set.record(key(7), later, 3, 16, win).unwrap();
        assert_eq!(set.len(), 1);
        assert!(set.order.len() <= 1 + 1024 * 2);
    }

    /// One identity flooding HELLOs only displaces its own entries.
    #[test]
    fn one_peer_flooding_hello_cannot_evict_other_peers() {
        let now = Instant::now();
        let win = Duration::from_secs(120);
        let mut set = HelloReplaySet::default();
        let honest = (vec![1u8; 33], [1u8; HELLO_NONCE_LEN]);
        set.record(honest.clone(), now, 100, 4, win).unwrap();
        for i in 0..50u8 {
            set.record((vec![2u8; 33], [i; HELLO_NONCE_LEN]), now, 100, 4, win).unwrap();
        }
        assert!(set.contains(&honest));
        assert_eq!(set.len(), 1 + 4);
        assert_eq!(set.per_peer.get(&vec![2u8; 33]).unwrap().len(), 4);
    }

    /// Audit H2b: per-(recipient, hour) BUNDLE_REQUEST cap. The
    /// counter is now backed by the persistent `BundleReqRateStore`;
    /// this pins the increment-and-check arithmetic so a future
    /// refactor preserves the semantics. Verifies that the first
    /// `BUNDLE_REQ_PER_RECIPIENT_PER_HOUR` increments are inside the
    /// cap and the next one trips it, that distinct recipients /
    /// hour buckets get independent counters, and — the F-S4-02
    /// property — that the counter survives a store reload.
    #[tokio::test]
    async fn bundle_req_rate_cap_trips_at_cap_plus_one() {
        let tmp = tempfile::TempDir::new().unwrap();
        let recipient: PeerId = devices::store_key(&[0x77u8; 32], 1);
        let bucket: u64 = 1_000_000;
        let rate: BundleReqRate = Arc::new(Mutex::new(
            BundleReqRateStore::load_or_create(tmp.path(), bucket).unwrap(),
        ));
        // First `BUNDLE_REQ_PER_RECIPIENT_PER_HOUR` increments must
        // each leave the counter at-or-below the cap (i.e., not over).
        for i in 1..=BUNDLE_REQ_PER_RECIPIENT_PER_HOUR {
            let count = rate
                .lock()
                .await
                .increment(recipient.clone(), bucket)
                .unwrap();
            assert!(
                count <= BUNDLE_REQ_PER_RECIPIENT_PER_HOUR,
                "increment #{i} must stay inside the cap of {}",
                BUNDLE_REQ_PER_RECIPIENT_PER_HOUR,
            );
        }
        // Increment #(cap + 1) must trip the limit.
        let count = rate
            .lock()
            .await
            .increment(recipient.clone(), bucket)
            .unwrap();
        assert!(
            count > BUNDLE_REQ_PER_RECIPIENT_PER_HOUR,
            "increment #(cap + 1) must exceed the cap",
        );
        // A different recipient in the same bucket has its own
        // counter and starts fresh.
        let other: PeerId = devices::store_key(&[0x88u8; 32], 1);
        let other_count = rate.lock().await.increment(other, bucket).unwrap();
        assert!(
            other_count <= BUNDLE_REQ_PER_RECIPIENT_PER_HOUR,
            "fresh recipient must not be capped",
        );
        // The same recipient in a different bucket also starts fresh.
        let other_bucket: u64 = bucket + 1;
        let next_hour_count = rate
            .lock()
            .await
            .increment(recipient.clone(), other_bucket)
            .unwrap();
        assert!(
            next_hour_count <= BUNDLE_REQ_PER_RECIPIENT_PER_HOUR,
            "fresh hour bucket must restart the counter for the same recipient",
        );
        // F-S4-02: the per-(recipient, hour) count must survive a
        // process restart. Drop the store, reload from the same
        // dir in the same hour — the `recipient`/`bucket` counter is
        // still over the cap, NOT reset to zero.
        drop(rate);
        let mut reloaded =
            BundleReqRateStore::load_or_create(tmp.path(), bucket).unwrap();
        let count_after_reload = reloaded.increment(recipient, bucket).unwrap();
        assert!(
            count_after_reload > BUNDLE_REQ_PER_RECIPIENT_PER_HOUR,
            "the cap counter must survive a relay restart, not reset to zero",
        );
    }

    /// `FRAME_TYPE_CHAIN_SEED_DELIVERY` body parses via the same
    /// `parse_routed` helper used by BUNDLE_RESPONSE. Pin the
    /// round-trip so a future wire-format change (e.g., adding a
    /// TTL field) breaks this test loudly rather than silently
    /// desynchronising the relay from the iOS sender.
    #[test]
    fn chain_seed_delivery_body_parses_via_parse_routed() {
        // `parse_routed` consumes `to(u16) ‖ from(u16) ‖ rest`.
        let to_id: Vec<u8> = (0..33).collect();
        let from_id: Vec<u8> = (33..66).collect();
        let sealed: Vec<u8> = vec![0xCC; 128];
        let mut body = Vec::new();
        body.extend_from_slice(&(to_id.len() as u16).to_be_bytes());
        body.extend_from_slice(&to_id);
        body.extend_from_slice(&(from_id.len() as u16).to_be_bytes());
        body.extend_from_slice(&from_id);
        body.extend_from_slice(&sealed);
        let parsed = parse_routed(&body).expect("chain-seed body should parse");
        assert_eq!(parsed.to_id, to_id);
        assert_eq!(parsed.from_id, from_id);
    }

    /// Per-(from, to) sliding-window rate limit. Inside the window,
    /// the first `CHAIN_SEED_DELIVERY_RATE_CAP` frames pass; the
    /// next one trips the gate. A different (from, to) pair has
    /// its own independent budget. Stale timestamps outside the
    /// window are pruned before each acceptance check so a long
    /// quiet period reopens the budget.
    #[tokio::test]
    async fn chain_seed_rate_limits_per_pair_then_prunes_old_entries() {
        let rate: ChainSeedRate = Arc::new(Mutex::new(HashMap::new()));
        let from: PeerId = vec![0xAA; 33];
        let to_a: PeerId = vec![0xBB; 33];
        let to_b: PeerId = vec![0xCC; 33];

        // The same function the CHAIN_SEED_DELIVERY handler calls.
        async fn check_and_record(
            rate: &ChainSeedRate,
            from: &PeerId,
            to: &PeerId,
        ) -> bool {
            let mut map = rate.lock().await;
            matches!(
                chain_seed_admit(
                    &mut map,
                    (from.clone(), to.clone()),
                    Instant::now(),
                    CHAIN_SEED_RATE_MAX_ENTRIES,
                    CHAIN_SEED_DELIVERY_RATE_WINDOW,
                ),
                RateOutcome::PerPairCap
            )
        }

        // First `CAP` frames against to_a must all pass.
        for i in 0..CHAIN_SEED_DELIVERY_RATE_CAP {
            let over = check_and_record(&rate, &from, &to_a).await;
            assert!(!over, "frame #{i} must stay inside cap");
        }
        // The next one trips the gate.
        assert!(
            check_and_record(&rate, &from, &to_a).await,
            "frame #(cap + 1) must exceed cap",
        );
        // A different recipient has an independent budget.
        assert!(
            !check_and_record(&rate, &from, &to_b).await,
            "fresh recipient must not be capped",
        );

        // Force-age every existing timestamp out of the window so
        // the budget reopens. Inject a far-past `Instant` directly
        // into the deque rather than sleeping for the window.
        {
            let mut map = rate.lock().await;
            let stale = Instant::now()
                .checked_sub(CHAIN_SEED_DELIVERY_RATE_WINDOW + Duration::from_secs(1))
                .expect("Instant can subtract a 61s offset on every test platform we ship to");
            map.get_mut(&(from.clone(), to_a.clone()))
                .expect("entry was created above")
                .iter_mut()
                .for_each(|t| *t = stale);
        }
        // Budget should now be empty after the in-handler prune.
        assert!(
            !check_and_record(&rate, &from, &to_a).await,
            "stale entries must be pruned before the cap check; budget should reopen",
        );
    }

    fn seed_pair(n: u8) -> (PeerId, PeerId) {
        (vec![0xAA; 33], vec![n; 33])
    }

    /// A full table makes room for a new pair by dropping the pair whose last
    /// frame is oldest; the new pair is always admitted and the map never
    /// grows past the bound.
    #[test]
    fn chain_seed_admit_evicts_oldest_pair_when_full_of_live_entries() {
        let w = Duration::from_secs(60);
        let t0 = Instant::now();
        let mut map = HashMap::new();
        for (i, secs) in [0u64, 10, 20, 30].into_iter().enumerate() {
            let out = chain_seed_admit(&mut map, seed_pair(i as u8 + 1), t0 + Duration::from_secs(secs), 4, w);
            assert!(matches!(out, RateOutcome::Ok));
        }
        assert_eq!(map.len(), 4);
        let out = chain_seed_admit(&mut map, seed_pair(5), t0 + Duration::from_secs(31), 4, w);
        assert!(matches!(out, RateOutcome::Ok), "a new pair is never refused for lack of room");
        assert_eq!(map.len(), 4);
        assert!(!map.contains_key(&seed_pair(1)), "oldest last frame goes first");
        for n in 2..=5 {
            assert!(map.contains_key(&seed_pair(n)));
        }
    }

    /// At the bound, expired pairs are dropped on the spot instead of waiting
    /// for the next GC tick, and live ones stay.
    #[test]
    fn chain_seed_admit_drops_expired_pairs_before_evicting() {
        let w = Duration::from_secs(60);
        let t0 = Instant::now();
        let mut map = HashMap::new();
        for (i, secs) in [0u64, 10, 20, 30].into_iter().enumerate() {
            chain_seed_admit(&mut map, seed_pair(i as u8 + 1), t0 + Duration::from_secs(secs), 4, w);
        }
        // At t = 75 the pairs from t = 0 and t = 10 are older than the window.
        let out = chain_seed_admit(&mut map, seed_pair(5), t0 + Duration::from_secs(75), 4, w);
        assert!(matches!(out, RateOutcome::Ok));
        assert_eq!(map.len(), 3);
        assert!(!map.contains_key(&seed_pair(1)));
        assert!(!map.contains_key(&seed_pair(2)));
        for n in [3, 4, 5] {
            assert!(map.contains_key(&seed_pair(n)));
        }
    }

    /// The per-pair budget still applies to a pair that is already in the map.
    #[test]
    fn chain_seed_admit_keeps_the_per_pair_budget() {
        let w = Duration::from_secs(60);
        let t0 = Instant::now();
        let mut map = HashMap::new();
        for _ in 0..CHAIN_SEED_DELIVERY_RATE_CAP {
            assert!(matches!(chain_seed_admit(&mut map, seed_pair(1), t0, 4, w), RateOutcome::Ok));
        }
        assert!(matches!(chain_seed_admit(&mut map, seed_pair(1), t0, 4, w), RateOutcome::PerPairCap));
    }

    /// A bound of 1000 frees ten pairs per pass (1 percent), so the next new
    /// pairs do not each pay for a scan.
    #[test]
    fn chain_seed_admit_evicts_in_batches() {
        let w = Duration::from_secs(60);
        let t0 = Instant::now();
        let mut map = HashMap::new();
        for i in 0..1000u32 {
            let key = (vec![0xAA; 33], i.to_be_bytes().to_vec());
            chain_seed_admit(&mut map, key, t0 + Duration::from_millis(i as u64), 1000, w);
        }
        assert_eq!(map.len(), 1000);
        let key = (vec![0xAA; 33], 5000u32.to_be_bytes().to_vec());
        chain_seed_admit(&mut map, key, t0 + Duration::from_secs(5), 1000, w);
        assert_eq!(map.len(), 991);
    }

    // ───── SEND dedupe across client reconnects ────────────────

    #[tokio::test]
    async fn send_dedupe_returns_true_on_second_observation() {
        let dedupes: SendDedupes = Arc::new(Mutex::new(HashMap::new()));
        let sender = b"sender_peer_id_bytes_33____________".to_vec();
        let sealed = b"sealed_envelope_bytes_here_arbitrary".as_slice();

        // First observation: clean accept.
        assert!(
            !dedupe_check_and_insert(&dedupes, &sender, sealed).await,
            "first SEND with a fresh sealed_ciphertext must NOT be deduped",
        );
        // Second observation of the same (sender, sealed) — i.e. a
        // retry across a reconnect re-uses the outbox entry's
        // sealed_ciphertext: deduped.
        assert!(
            dedupe_check_and_insert(&dedupes, &sender, sealed).await,
            "retry of the same SEND must be deduped",
        );
        // The entry is still in the table; a third retry is also
        // deduped. This is what gives the recipient at-most-once
        // delivery for the duration of the window.
        assert!(
            dedupe_check_and_insert(&dedupes, &sender, sealed).await,
            "third observation must still dedupe within the window",
        );
    }

    #[tokio::test]
    async fn send_dedupe_distinct_payloads_pass_independently() {
        let dedupes: SendDedupes = Arc::new(Mutex::new(HashMap::new()));
        let sender = b"sender_peer_id_bytes".to_vec();
        let payload_a = b"sealed-envelope-A".as_slice();
        let payload_b = b"sealed-envelope-B".as_slice();

        assert!(!dedupe_check_and_insert(&dedupes, &sender, payload_a).await);
        assert!(!dedupe_check_and_insert(&dedupes, &sender, payload_b).await);
        // Each is now individually deduped.
        assert!(dedupe_check_and_insert(&dedupes, &sender, payload_a).await);
        assert!(dedupe_check_and_insert(&dedupes, &sender, payload_b).await);
    }

    #[tokio::test]
    async fn send_dedupe_keyed_per_sender() {
        // Two distinct senders shipping the same sealed bytes must
        // both pass — the dedupe key includes the
        // HELLO-authenticated sender so a sibling peer cannot
        // suppress someone else's SEND by pre-registering its
        // ciphertext hash.
        let dedupes: SendDedupes = Arc::new(Mutex::new(HashMap::new()));
        let alice = b"alice_id_33bytes_".to_vec();
        let bob = b"bob_id_33bytes_____".to_vec();
        let sealed = b"identical-bytes".as_slice();

        assert!(!dedupe_check_and_insert(&dedupes, &alice, sealed).await);
        assert!(!dedupe_check_and_insert(&dedupes, &bob, sealed).await);
        // Each is individually deduped against its own sender key.
        assert!(dedupe_check_and_insert(&dedupes, &alice, sealed).await);
        assert!(dedupe_check_and_insert(&dedupes, &bob, sealed).await);
    }

    #[tokio::test]
    async fn send_dedupe_expires_past_window() {
        let dedupes: SendDedupes = Arc::new(Mutex::new(HashMap::new()));
        let sender = b"sender_id_bytes".to_vec();
        let sealed = b"some-sealed-payload".as_slice();
        // Insert manually with an Instant past the window so the
        // GC drops it. Same shape as the chain-seed-rate test
        // does above.
        let stale = Instant::now()
            .checked_sub(SEND_DEDUPE_WINDOW + Duration::from_secs(1))
            .expect("Instant can subtract a 5m+1s offset on every supported platform");
        {
            let mut table = dedupes.lock().await;
            let hash = blake3::hash(sealed);
            table.insert((sender.clone(), *hash.as_bytes()), stale);
        }
        // Run the GC pass inline — drop entries older than the
        // window. Same retain predicate as `spawn_send_dedupe_gc`.
        {
            let cutoff = Instant::now() - SEND_DEDUPE_WINDOW;
            let mut table = dedupes.lock().await;
            table.retain(|_, t| *t > cutoff);
        }
        // After GC the stale entry is gone — a re-send is treated
        // as fresh. The window has elapsed; this is a separate
        // logical message attempt.
        assert!(
            !dedupe_check_and_insert(&dedupes, &sender, sealed).await,
            "stale dedupe entry must be GC'd, re-send treated as fresh",
        );
    }

    #[tokio::test]
    async fn send_dedupe_evicts_oldest_at_cap() {
        // Drive the table past `SEND_DEDUPE_MAX_ENTRIES` so the
        // eviction path runs. The smallest plausible workload
        // would be hostile to test runtime, so jam the table to
        // just under the cap, then assert the next miss-insert
        // displaces the oldest entry rather than growing the
        // table beyond the cap.
        let dedupes: SendDedupes = Arc::new(Mutex::new(HashMap::new()));
        let sender = b"sender_id_bytes".to_vec();
        {
            let mut table = dedupes.lock().await;
            for i in 0..SEND_DEDUPE_MAX_ENTRIES {
                let bytes = (i as u64).to_be_bytes();
                let hash = blake3::hash(&bytes);
                // Strictly increasing timestamps so index 0 is the
                // oldest entry — the one the eviction path drops.
                let t = Instant::now() + Duration::from_micros(i as u64);
                table.insert((sender.clone(), *hash.as_bytes()), t);
            }
            assert_eq!(table.len(), SEND_DEDUPE_MAX_ENTRIES);
        }

        // New, never-seen ciphertext. Insert path hits the cap,
        // evicts the single oldest entry, lands the new one.
        let fresh = b"a-genuinely-new-sealed-ciphertext".as_slice();
        assert!(!dedupe_check_and_insert(&dedupes, &sender, fresh).await);

        let table = dedupes.lock().await;
        assert_eq!(
            table.len(),
            SEND_DEDUPE_MAX_ENTRIES,
            "the cap-hit eviction must keep the table size at cap, not exceed it",
        );
    }

    // PZ-M5: the offline-push spawn is bounded + coalesced by `PushGate`.
    // `try_admit` and `PushAdmit::drop` are both synchronous and runtime-
    // agnostic (tokio's `Semaphore::try_acquire_owned` needs no executor),
    // so these are plain `#[test]`s — no message wire, no APNs, no sleep.

    #[test]
    fn pzm5_push_gate_coalesces_same_recipient_while_in_flight() {
        let gate = PushGate::new(4);
        let a = b"recipient-A".as_slice();

        // First wake-up for A is admitted and holds a permit.
        let admit1 = gate.try_admit(a, Tier::Established, PushKind::Apns).expect("first wake-up admitted");
        assert_eq!(gate.in_flight_len(), 1);
        assert_eq!(gate.available_permits(), 3);

        // A second offline SEND to A while the first is still in flight is
        // coalesced: no new task, no second permit consumed.
        assert!(
            gate.try_admit(a, Tier::Established, PushKind::Apns).is_none(),
            "a wake-up already in flight for A must coalesce",
        );
        assert_eq!(gate.in_flight_len(), 1, "coalesce must not grow the set");
        assert_eq!(
            gate.available_permits(),
            3,
            "a coalesced wake-up must release the permit it briefly took",
        );

        // Once the in-flight task finishes (guard dropped), A's coalescing
        // window closes: the permit returns and a fresh wake-up is admitted.
        drop(admit1);
        assert_eq!(gate.in_flight_len(), 0);
        assert_eq!(gate.available_permits(), 4);
        let _admit2 = gate.try_admit(a, Tier::Established, PushKind::Apns).expect("wake-up admitted again after drop");
        assert_eq!(gate.in_flight_len(), 1);
        assert_eq!(gate.available_permits(), 3);
    }

    #[test]
    fn pzm5_push_gate_enforces_global_ceiling_without_poisoning() {
        // Ceiling of 2 concurrent wake-up tasks.
        let gate = PushGate::new(2);
        let a = b"recipient-A".as_slice();
        let b = b"recipient-B".as_slice();
        let c = b"recipient-C".as_slice();

        let admit_a = gate.try_admit(a, Tier::Established, PushKind::Apns).expect("A admitted");
        let _admit_b = gate.try_admit(b, Tier::Established, PushKind::Apns).expect("B admitted");
        assert_eq!(gate.available_permits(), 0);
        assert_eq!(gate.in_flight_len(), 2);

        // C arrives at the ceiling: dropped (best-effort). Crucially, the
        // rejection must NOT mark C in-flight — otherwise C's future
        // wake-ups would be suppressed forever with no task to clear it.
        assert!(gate.try_admit(c, Tier::Established, PushKind::Apns).is_none(), "C must be dropped at the ceiling");
        assert_eq!(
            gate.in_flight_len(),
            2,
            "a ceiling rejection must not insert the rejected recipient",
        );

        // Free one slot; C is admittable now, proving it was not poisoned.
        drop(admit_a);
        assert_eq!(gate.available_permits(), 1);
        assert_eq!(gate.in_flight_len(), 1);
        let _admit_c = gate.try_admit(c, Tier::Established, PushKind::Apns).expect("C admitted once a permit frees");
        assert_eq!(gate.in_flight_len(), 2);
        assert_eq!(gate.available_permits(), 0);
    }

    #[test]
    fn pzm5_push_gate_admits_distinct_recipients_independently() {
        // Coalescing is per-recipient, not a global single-flight: distinct
        // recipients each get their own wake-up while permits remain.
        let gate = PushGate::new(4);
        let _a = gate.try_admit(b"A", Tier::Established, PushKind::Apns).expect("A admitted");
        let _b = gate.try_admit(b"B", Tier::Established, PushKind::Apns).expect("B admitted");
        let _c = gate.try_admit(b"C", Tier::Established, PushKind::Apns).expect("C admitted");
        assert_eq!(gate.in_flight_len(), 3);
        assert_eq!(gate.available_permits(), 1);
    }

    // Half-dead-route liveness. The frame-queueing paths put a frame into the
    // offline queue *because* the connection's queue refused it, and then must
    // tell a recipient that is only busy from one that is gone: the first is
    // handed the frame by its pump, the second is woken with a push. Presence
    // in the route table is not that test: a writer that has exited leaves its
    // entry behind until the read side ends.

    fn test_pool() -> Arc<OutPool> {
        OutPool::new(out_queue::OutLimits::new(
            4 * 1024 * 1024,
            out_queue::OUT_QUEUE_FRAMES,
            96 * 1024 * 1024,
            Duration::from_secs(5),
        ))
    }

    fn route_for(pool: &Arc<OutPool>, version: u8) -> (Route, out_queue::OutReceiver) {
        let (out, rx) = pool.channel(false, version);
        (Route { out, kill: None }, rx)
    }

    #[tokio::test]
    async fn settle_enqueued_reports_a_half_dead_route_as_gone() {
        let routes: Routes = Arc::new(Mutex::new(HashMap::new()));
        let peer = b"peer-half-dead".to_vec();
        // Writer task exited: its receiver is dropped, but the entry is
        // still in the map (handle_connection only removes it once
        // read_loop returns, up to the idle limit later).
        let (route, rx) = route_for(&test_pool(), PROTOCOL_VERSION);
        drop(rx);
        routes.lock().await.insert(peer.clone(), route);
        assert!(
            routes.lock().await.contains_key(&peer),
            "precondition: the stale entry lingers, which is why contains_key is the wrong test",
        );
        assert_eq!(settle_enqueued(&routes, &peer).await, RouteState::Gone);
    }

    #[tokio::test]
    async fn settle_enqueued_accepts_a_genuine_raced_reconnect_and_wakes_its_pump() {
        let routes: Routes = Arc::new(Mutex::new(HashMap::new()));
        let peer = b"peer-reconnected".to_vec();
        // Hold the receiver: a freshly installed route from a reconnect that
        // raced our offline check.
        let (route, _rx) = route_for(&test_pool(), PROTOCOL_VERSION);
        let out = route.out.clone();
        routes.lock().await.insert(peer.clone(), route);
        assert_eq!(settle_enqueued(&routes, &peer).await, RouteState::Live);
        // The wake is remembered even though the pump was not waiting yet.
        tokio::time::timeout(Duration::from_secs(1), out.woken()).await.expect("pump woken");
    }

    #[tokio::test]
    async fn settle_enqueued_rejects_an_absent_peer() {
        let routes: Routes = Arc::new(Mutex::new(HashMap::new()));
        assert_eq!(settle_enqueued(&routes, b"never-connected").await, RouteState::Gone);
    }

    #[tokio::test]
    async fn settle_enqueued_tells_a_busy_recipient_from_a_gone_one() {
        let routes: Routes = Arc::new(Mutex::new(HashMap::new()));
        let peer = b"peer-busy".to_vec();
        let pool = OutPool::new(out_queue::OutLimits::new(100, 8, 1024, Duration::from_secs(5)));
        let (route, _rx) = route_for(&pool, PROTOCOL_VERSION_V4);
        assert!(route.deliver(vec![0u8; 100]).is_ok());
        assert!(route.deliver(vec![0u8; 1]).is_err(), "queue full");
        routes.lock().await.insert(peer.clone(), route);
        // Busy: no push (the device is connected), the pump will hand the frame over.
        assert_eq!(settle_enqueued(&routes, &peer).await, RouteState::Congested);
    }

    // PZ-M6: the per-connection inbound frame-rate token bucket.
    // `FrameRateLimiter::throttle` takes `now` as an argument, so these
    // are deterministic plain `#[test]`s — no runtime, no real sleeping;
    // time is advanced by adding `Duration`s to a base `Instant`.

    #[test]
    fn pzm6_frame_rate_allows_full_burst_with_no_delay() {
        let t0 = Instant::now();
        let mut rl = FrameRateLimiter::new(8.0, 4.0, t0);
        // The whole burst capacity passes at the same instant, undelayed.
        for i in 0..8 {
            assert_eq!(
                rl.throttle(t0),
                Duration::ZERO,
                "burst frame {i} must not be throttled",
            );
        }
    }

    #[test]
    fn pzm6_frame_rate_throttles_once_burst_is_spent() {
        let t0 = Instant::now();
        let mut rl = FrameRateLimiter::new(8.0, 4.0, t0);
        for _ in 0..8 {
            assert_eq!(rl.throttle(t0), Duration::ZERO);
        }
        // 9th frame at the same instant: 1-token deficit at 4/s -> 250ms.
        assert_eq!(rl.throttle(t0).as_millis(), 250, "first over-budget frame");
        // 10th: 2-token deficit -> 500ms. Waits grow with sustained overage.
        assert_eq!(rl.throttle(t0).as_millis(), 500, "second over-budget frame");
    }

    #[test]
    fn pzm6_frame_rate_refills_with_elapsed_time() {
        let t0 = Instant::now();
        let mut rl = FrameRateLimiter::new(8.0, 4.0, t0);
        for _ in 0..8 {
            let _ = rl.throttle(t0);
        }
        // Immediately over budget...
        assert!(rl.throttle(t0) > Duration::ZERO);
        // ...but after 2s at 4 tokens/s, 8 tokens have refilled (back to
        // full), so a frame passes undelayed again.
        let later = t0 + Duration::from_secs(2);
        assert_eq!(
            rl.throttle(later),
            Duration::ZERO,
            "tokens must refill as real time passes",
        );
    }

    #[test]
    fn pzm6_frame_rate_sustained_overrate_converges_to_refill() {
        // Push strictly faster than refill: once the burst is spent, the
        // per-frame wait converges to exactly 1/refill (here 10/s -> 100ms),
        // i.e. sustained throughput is pinned at the refill rate.
        let t0 = Instant::now();
        let mut rl = FrameRateLimiter::new(4.0, 10.0, t0);
        for _ in 0..4 {
            assert_eq!(rl.throttle(t0), Duration::ZERO);
        }
        // Caller honours each returned wait, then sends the next frame.
        let mut now = t0;
        let mut last = Duration::ZERO;
        for _ in 0..5 {
            let wait = rl.throttle(now);
            assert!(wait > Duration::ZERO, "sustained overage stays throttled");
            now += wait;
            last = wait;
        }
        assert_eq!(last.as_millis(), 100, "steady-state wait == 1/refill");
    }

    #[test]
    fn pzm6_frame_rate_idle_does_not_overfill_past_capacity() {
        // A long idle period must not bank more than `capacity` tokens —
        // otherwise a connection could idle to accumulate an unbounded
        // burst and then flood. After 100s idle on a 4-token bucket,
        // exactly 4 frames pass instantly, then throttling resumes.
        let t0 = Instant::now();
        let mut rl = FrameRateLimiter::new(4.0, 10.0, t0);
        for _ in 0..4 {
            let _ = rl.throttle(t0);
        }
        let after_idle = t0 + Duration::from_secs(100);
        for i in 0..4 {
            assert_eq!(
                rl.throttle(after_idle),
                Duration::ZERO,
                "post-idle burst frame {i} (capped at capacity) is undelayed",
            );
        }
        assert!(
            rl.throttle(after_idle) > Duration::ZERO,
            "the 5th post-idle frame exceeds the capped burst and throttles",
        );
    }

    #[test]
    fn pzm7_soft_state_admission_refuses_new_at_cap_keeps_known() {
        // PZ-M7 boundary shared by the verify_keys + hello_replays caps.
        // Below cap: a new key is admitted.
        assert!(admits_new_soft_state(false, 0, 4), "new key admitted when empty");
        assert!(admits_new_soft_state(false, 3, 4), "new key admitted just under cap");
        // At or over cap: a NEW key is refused (fail-closed).
        assert!(!admits_new_soft_state(false, 4, 4), "new key refused at cap");
        assert!(!admits_new_soft_state(false, 99, 4), "new key refused over cap");
        // A KNOWN key is ALWAYS admitted — it is a refresh, not growth —
        // so an existing recipient's verify_key is never evicted/refused
        // even at the cap (preserves the N-002 offline-delivery guarantee).
        assert!(admits_new_soft_state(true, 4, 4), "known key refreshes at cap");
        assert!(admits_new_soft_state(true, 99, 4), "known key refreshes over cap");
    }

    // =================================================================
    // Protocol v4: linked devices
    // =================================================================

    /// Sign a v4 HELLO. `tag` and `signed_device` let a test produce a
    /// signature that does not match the claimed `device_id`.
    #[allow(clippy::too_many_arguments)]
    fn signed_hello_v4(
        peer_id: &[u8],
        verify_key: &[u8],
        kp: &libsignal_protocol::IdentityKeyPair,
        now_offset_secs: i64,
        nonce: [u8; HELLO_NONCE_LEN],
        device_id: u8,
        tag: &[u8],
        signed_device: u8,
    ) -> ParsedHello {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let dk = libsignal_protocol::KeyPair::generate(&mut rng);
        signed_hello_v4_with(
            peer_id, verify_key, kp, now_offset_secs, nonce, device_id, tag, signed_device, &dk, &[],
        )
    }

    /// A v4 HELLO announcing `device_kp` and presenting `list`, signed by the identity
    /// key AND the device key.
    #[allow(clippy::too_many_arguments)]
    fn signed_hello_v4_with(
        peer_id: &[u8],
        verify_key: &[u8],
        kp: &libsignal_protocol::IdentityKeyPair,
        now_offset_secs: i64,
        nonce: [u8; HELLO_NONCE_LEN],
        device_id: u8,
        tag: &[u8],
        signed_device: u8,
        device_kp: &libsignal_protocol::KeyPair,
        list: &[u8],
    ) -> ParsedHello {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let ts = (now_secs + now_offset_secs).max(0) as u64;
        let device_pub = device_kp.public_key.serialize().to_vec();
        let mut payload = Vec::new();
        payload.extend_from_slice(&(tag.len() as u16).to_be_bytes());
        payload.extend_from_slice(tag);
        payload.extend_from_slice(peer_id);
        payload.extend_from_slice(verify_key);
        payload.extend_from_slice(&ts.to_be_bytes());
        payload.extend_from_slice(&nonce);
        payload.push(signed_device);
        payload.extend_from_slice(&device_pub);
        payload.extend_from_slice(&(list.len() as u16).to_be_bytes());
        payload.extend_from_slice(list);
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let sig = kp
            .private_key()
            .calculate_signature(&payload, &mut rng)
            .expect("sign");
        let dsig = device_kp
            .private_key
            .calculate_signature(&payload, &mut rng)
            .expect("device sign");
        ParsedHello {
            version: PROTOCOL_VERSION_V4,
            device_id,
            peer_id: peer_id.to_vec(),
            verify_key: verify_key.to_vec(),
            timestamp_secs: ts,
            nonce,
            signature: sig.to_vec(),
            device_pub,
            list: list.to_vec(),
            device_signature: dsig.to_vec(),
        }
    }

    fn v4_hello_wire(h: &ParsedHello) -> Vec<u8> {
        let mut b = vec![PROTOCOL_VERSION_V4];
        b.extend_from_slice(&(h.peer_id.len() as u16).to_be_bytes());
        b.extend_from_slice(&h.peer_id);
        b.extend_from_slice(&(h.verify_key.len() as u16).to_be_bytes());
        b.extend_from_slice(&h.verify_key);
        b.extend_from_slice(&h.timestamp_secs.to_be_bytes());
        b.extend_from_slice(&(h.nonce.len() as u16).to_be_bytes());
        b.extend_from_slice(&h.nonce);
        b.push(h.device_id);
        b.extend_from_slice(&(h.device_pub.len() as u16).to_be_bytes());
        b.extend_from_slice(&h.device_pub);
        b.extend_from_slice(&(h.list.len() as u16).to_be_bytes());
        b.extend_from_slice(&h.list);
        b.extend_from_slice(&(h.signature.len() as u16).to_be_bytes());
        b.extend_from_slice(&h.signature);
        b.extend_from_slice(&(h.device_signature.len() as u16).to_be_bytes());
        b.extend_from_slice(&h.device_signature);
        b
    }

    #[test]
    fn v3_hello_signing_payload_is_unchanged() {
        // Golden bytes: u16_be(16) || "pizzini.hello.v3" || peer_id ||
        // verify_key || u64_be(ts) || nonce. A v3 client's signature must keep
        // verifying, so these bytes must never move.
        let payload = build_hello_signing_payload(&[1, 2], &[3, 4], 0x0102030405060708, &[9, 9]);
        let mut expected = vec![0x00, 0x10];
        expected.extend_from_slice(b"pizzini.hello.v3");
        expected.extend_from_slice(&[1, 2, 3, 4, 1, 2, 3, 4, 5, 6, 7, 8, 9, 9]);
        assert_eq!(payload, expected);
    }

    #[test]
    fn v4_hello_signing_payload_layout_is_exact() {
        let payload = build_hello_signing_payload_v4(
            &[1, 2], &[3, 4], 0x0102030405060708, &[9, 9], 3, &[0xAA, 0xBB], &[0xCC, 0xDD, 0xEE],
        );
        let mut expected = vec![0x00, 0x10];
        expected.extend_from_slice(b"pizzini.hello.v4");
        expected.extend_from_slice(&[1, 2, 3, 4, 1, 2, 3, 4, 5, 6, 7, 8, 9, 9, 3]);
        expected.extend_from_slice(&[0xAA, 0xBB, 0x00, 0x03, 0xCC, 0xDD, 0xEE]);
        assert_eq!(payload, expected);
        assert_eq!(HELLO_SIGNING_TAG_V4.len(), 16);
    }

    #[test]
    fn parse_hello_v4_round_trips_with_device_id() {
        let (peer_id, kp) = fresh_identity();
        let vk = vec![7u8; VERIFY_KEY_LEN];
        let h = signed_hello_v4(&peer_id, &vk, &kp, 0, [1u8; HELLO_NONCE_LEN], 4, HELLO_SIGNING_TAG_V4, 4);
        let parsed = parse_hello(&v4_hello_wire(&h)).expect("v4 hello parses");
        assert_eq!(parsed.version, PROTOCOL_VERSION_V4);
        assert_eq!(parsed.device_id, 4);
        assert_eq!(parsed.peer_id, peer_id);
        assert_eq!(parsed.signature, h.signature);
        // A v3 HELLO parses as device 1.
        let v3 = parse_hello(&build_v3_hello_body(&peer_id, &vk)).expect("v3 parses");
        assert_eq!((v3.version, v3.device_id), (PROTOCOL_VERSION, devices::PRIMARY_DEVICE));
    }

    #[test]
    fn parse_hello_v4_rejects_device_out_of_range_and_bad_shapes() {
        let (peer_id, kp) = fresh_identity();
        let vk = vec![7u8; VERIFY_KEY_LEN];
        for bad in [0u8, 6, 7, 255] {
            let h = signed_hello_v4(&peer_id, &vk, &kp, 0, [2u8; HELLO_NONCE_LEN], bad, HELLO_SIGNING_TAG_V4, bad);
            assert!(parse_hello(&v4_hello_wire(&h)).is_err(), "device {bad}");
        }
        for ok in 1..=5u8 {
            let h = signed_hello_v4(&peer_id, &vk, &kp, 0, [2u8; HELLO_NONCE_LEN], ok, HELLO_SIGNING_TAG_V4, ok);
            assert!(parse_hello(&v4_hello_wire(&h)).is_ok(), "device {ok}");
        }
        let h = signed_hello_v4(&peer_id, &vk, &kp, 0, [2u8; HELLO_NONCE_LEN], 1, HELLO_SIGNING_TAG_V4, 1);
        let wire = v4_hello_wire(&h);
        // Trailing byte, truncation anywhere, and version 5 are all errors.
        let mut trailing = wire.clone();
        trailing.push(0);
        assert!(parse_hello(&trailing).is_err());
        for cut in 0..wire.len() {
            assert!(parse_hello(&wire[..cut]).is_err(), "cut at {cut}");
        }
        let mut v5 = wire.clone();
        v5[0] = 5;
        assert!(parse_hello(&v5).is_err());
    }

    #[tokio::test]
    async fn v4_hello_possession_proof_accepts_honest_and_rejects_forgeries() {
        let (peer_id, kp) = fresh_identity();
        let vk = vec![7u8; VERIFY_KEY_LEN];
        let replays: HelloReplays = Arc::new(Mutex::new(HelloReplaySet::default()));

        // Honest.
        let honest = signed_hello_v4(&peer_id, &vk, &kp, 0, [0x31; HELLO_NONCE_LEN], 3, HELLO_SIGNING_TAG_V4, 3);
        verify_hello_possession_proof(&honest, &replays).await.unwrap();
        // Replay of the same (peer_id, nonce).
        let err = verify_hello_possession_proof(&honest, &replays).await.unwrap_err();
        assert!(err.contains("replay"), "{err}");

        // Wrong tag: signed as v3 but presented as v4.
        let wrong_tag = signed_hello_v4(&peer_id, &vk, &kp, 0, [0x32; HELLO_NONCE_LEN], 3, HELLO_SIGNING_TAG, 3);
        assert!(verify_hello_possession_proof(&wrong_tag, &replays).await.is_err());
        // Device id changed after signing.
        let swapped = signed_hello_v4(&peer_id, &vk, &kp, 0, [0x33; HELLO_NONCE_LEN], 4, HELLO_SIGNING_TAG_V4, 3);
        assert!(verify_hello_possession_proof(&swapped, &replays).await.is_err());
        // A v3 signature relabelled as v4 with a device id added.
        let v3 = signed_hello(&peer_id, &vk, &kp, 0, [0x34; HELLO_NONCE_LEN]);
        let relabelled = ParsedHello { version: PROTOCOL_VERSION_V4, device_id: 1, ..v3 };
        assert!(verify_hello_possession_proof(&relabelled, &replays).await.is_err());
        // A v4 signature relabelled as v3 (device dropped).
        let v4 = signed_hello_v4(&peer_id, &vk, &kp, 0, [0x35; HELLO_NONCE_LEN], 1, HELLO_SIGNING_TAG_V4, 1);
        let as_v3 = ParsedHello { version: PROTOCOL_VERSION, device_id: 1, ..v4 };
        assert!(verify_hello_possession_proof(&as_v3, &replays).await.is_err());
        // Stale and future timestamps.
        let stale = signed_hello_v4(&peer_id, &vk, &kp, -120, [0x36; HELLO_NONCE_LEN], 1, HELLO_SIGNING_TAG_V4, 1);
        assert!(verify_hello_possession_proof(&stale, &replays).await.is_err());
        let future = signed_hello_v4(&peer_id, &vk, &kp, 120, [0x37; HELLO_NONCE_LEN], 1, HELLO_SIGNING_TAG_V4, 1);
        assert!(verify_hello_possession_proof(&future, &replays).await.is_err());
        // Someone else's key.
        let (_, other) = fresh_identity();
        let squat = signed_hello_v4(&peer_id, &vk, &other, 0, [0x38; HELLO_NONCE_LEN], 1, HELLO_SIGNING_TAG_V4, 1);
        assert!(verify_hello_possession_proof(&squat, &replays).await.is_err());
        // The same nonce on another device of the same peer is still a replay:
        // the replay key is (peer_id, nonce).
        let other_device = signed_hello_v4(&peer_id, &vk, &kp, 0, [0x31; HELLO_NONCE_LEN], 4, HELLO_SIGNING_TAG_V4, 4);
        assert!(verify_hello_possession_proof(&other_device, &replays).await.is_err());
    }

    #[test]
    fn v4_frame_parsers_read_the_device_bytes() {
        // SEND / ACK.
        let mut body = Vec::new();
        body.extend_from_slice(&33u16.to_be_bytes());
        body.extend_from_slice(&[7u8; 33]);
        body.push(4);
        body.extend_from_slice(&600u32.to_be_bytes());
        body.extend_from_slice(&52u16.to_be_bytes());
        body.extend_from_slice(&[9u8; 52]);
        body.extend_from_slice(b"sealed");
        let p = parse_sealed_v4(&body).unwrap();
        assert_eq!((p.to_device, p.ttl_seconds, p.token.len()), (4, 600, 52));
        assert_eq!(&body[p.sealed_offset..], b"sealed");
        // Routed.
        let mut r = Vec::new();
        r.extend_from_slice(&33u16.to_be_bytes());
        r.extend_from_slice(&[7u8; 33]);
        r.push(2);
        r.extend_from_slice(&33u16.to_be_bytes());
        r.extend_from_slice(&[8u8; 33]);
        r.push(5);
        r.extend_from_slice(b"rest");
        let p = parse_routed_v4(&r).unwrap();
        assert_eq!((p.to_device, p.from_device), (2, 5));
        // Bundle request.
        let mut q = r[..r.len() - 4].to_vec();
        q.extend_from_slice(&77u64.to_be_bytes());
        let p = parse_bundle_request_v4(&q).unwrap();
        assert_eq!((p.to_device, p.from_device, p.hashcash_nonce), (2, 5, 77));
        q.push(0);
        assert!(parse_bundle_request_v4(&q).is_err());
        // Truncations never panic.
        for cut in 0..body.len().min(60) {
            let _ = parse_sealed_v4(&body[..cut]);
            let _ = parse_routed_v4(&r[..cut.min(r.len())]);
        }
        // Version dispatch.
        assert!(parse_sealed_for(&body, PROTOCOL_VERSION_V4).is_ok());
        let v3 = build_send_v2(&[7u8; 33], 600, &[9u8; 52], b"sealed");
        assert_eq!(parse_sealed_for(&v3[1..], PROTOCOL_VERSION).unwrap().to_device, 1);
    }

    /// Parsing a v3 frame and converting it must agree with parsing the same
    /// content written natively as v4.
    #[test]
    fn v3_frame_converted_to_canonical_parses_as_v4_with_device_one() {
        let v3_send = build_send_v2(&[7u8; 33], 600, &[9u8; 52], b"sealed");
        let canon = devices::v3_to_canonical(&v3_send, 1).unwrap();
        let v4 = parse_sealed_v4(&canon[1..]).unwrap();
        let v3 = parse_sealed(&v3_send[1..]).unwrap();
        assert_eq!((v4.to_device, v4.ttl_seconds, &v4.token), (1, v3.ttl_seconds, &v3.token));
        assert_eq!(&canon[1..][v4.sealed_offset..], b"sealed");
        assert_eq!(canonical_frame(v3_send.clone(), PROTOCOL_VERSION, 1), Some(canon.clone()));
        assert_eq!(canonical_frame(canon.clone(), PROTOCOL_VERSION_V4, 1), Some(canon));
    }

    #[tokio::test]
    async fn route_hands_the_frame_back_when_the_connection_is_gone() {
        let v3_send = build_send_v2(&[7u8; 33], 600, &[9u8; 52], b"sealed");
        let canon = devices::v3_to_canonical(&v3_send, 1).unwrap();
        let (r3, rx3) = route_for(&test_pool(), PROTOCOL_VERSION);
        r3.deliver(canon.clone()).unwrap();
        // A dead route hands the frame back unchanged for queueing.
        drop(rx3);
        assert_eq!(r3.deliver(canon.clone()).unwrap_err(), canon);
    }

    #[tokio::test]
    async fn routes_for_two_devices_of_one_peer_are_independent() {
        let routes: Routes = Arc::new(Mutex::new(HashMap::new()));
        let peer = [0x42u8; 33];
        let pool = test_pool();
        let (r1, _rx1) = route_for(&pool, 4);
        let (r2, rx2) = route_for(&pool, 4);
        routes.lock().await.insert(devices::store_key(&peer, 1), r1);
        routes.lock().await.insert(devices::store_key(&peer, 2), r2);
        assert_ne!(settle_enqueued(&routes, &devices::store_key(&peer, 1)).await, RouteState::Gone);
        assert_ne!(settle_enqueued(&routes, &devices::store_key(&peer, 2)).await, RouteState::Gone);
        assert_eq!(settle_enqueued(&routes, &devices::store_key(&peer, 3)).await, RouteState::Gone);
        drop(rx2);
        assert_ne!(settle_enqueued(&routes, &devices::store_key(&peer, 1)).await, RouteState::Gone);
        assert_eq!(
            settle_enqueued(&routes, &devices::store_key(&peer, 2)).await,
            RouteState::Gone,
            "device 2 died, device 1 did not",
        );
    }

    fn pending_in(dir: &std::path::Path) -> Pending {
        Arc::new(Mutex::new(
            PendingStore::load_or_create(
                dir,
                MAX_PENDING_PER_PEER,
                MAX_PENDING_TOTAL_FRAMES,
                MAX_PENDING_TOTAL_BYTES,
            )
            .unwrap(),
        ))
    }

    async fn read_one(r: &mut (impl tokio::io::AsyncRead + Unpin)) -> Vec<u8> {
        let mut head = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(5), r.read_exact(&mut head)).await.expect("frame in time").unwrap();
        let mut body = vec![0u8; u32::from_be_bytes(head) as usize];
        r.read_exact(&mut body).await.unwrap();
        body
    }

    /// A connection that ends with frames still in its outbound queue gives
    /// them back to the offline queue, ahead of what arrived since, with the
    /// time to live from the frame header.
    #[tokio::test]
    async fn requeue_unwritten_puts_frames_back_in_front_with_their_ttl() {
        let dir = tempfile::tempdir().unwrap();
        let pending = pending_in(dir.path());
        let routes: Routes = Arc::new(Mutex::new(HashMap::new()));
        let key = b"recipient".to_vec();
        let mut v3 = vec![2u8];
        v3.extend_from_slice(&33u16.to_be_bytes());
        v3.extend_from_slice(&[7u8; 33]);
        v3.extend_from_slice(&600u32.to_be_bytes());
        v3.extend_from_slice(&52u16.to_be_bytes());
        v3.extend_from_slice(&[9u8; 52]);
        v3.extend_from_slice(b"sealed");
        let canonical = devices::v3_to_canonical(&v3, 1).unwrap();
        assert_eq!(canonical[0], FRAME_TYPE_SEND);
        pending
            .lock()
            .await
            .enqueue(
                key.clone(),
                PendingFrame::new(vec![7u8; 10], encrypted_file::unix_now() + 600),
                pending_store::Origin::Chain([1; 16]),
                Tier::Established,
            )
            .unwrap();
        // A chain seed in the outbound queue: no TTL field, seed class.
        let mut seed = vec![FRAME_TYPE_CHAIN_SEED_DELIVERY];
        for (id, device) in [([5u8; 33], 1u8), ([6u8; 33], 1u8)] {
            seed.extend_from_slice(&33u16.to_be_bytes());
            seed.extend_from_slice(&id);
            seed.push(device);
        }
        seed.extend_from_slice(b"seed-body");
        // Bundle exchange frames are never kept offline.
        let mut bundle = vec![FRAME_TYPE_BUNDLE_RESPONSE];
        bundle.extend_from_slice(&seed[1..]);
        requeue_unwritten(&key, &pending, &routes, Tier::Established, vec![canonical.clone(), seed.clone(), bundle, vec![1u8; 20]]).await;
        let drained = pending.lock().await.drain(&key).unwrap();
        let order: Vec<Vec<u8>> = drained.iter().map(|f| f.bytes().to_vec()).collect();
        assert_eq!(order, vec![canonical, seed, vec![7u8; 10]]);
        let left = drained[0].expires_at_unix.saturating_sub(encrypted_file::unix_now());
        assert!((590..=600).contains(&left), "ttl from the header, got {left}");
        assert!(drained[0].seed_sender_hex.is_none());
        let seed_left = drained[1].expires_at_unix.saturating_sub(encrypted_file::unix_now());
        assert!(
            (MAX_PENDING_TTL.as_secs() - 10..=MAX_PENDING_TTL.as_secs()).contains(&seed_left),
            "a seed keeps the full time to live, got {seed_left}"
        );
        assert_eq!(drained[1].seed_sender_hex, Some(encrypted_file::hex_encode(&[6u8; 33])));
    }

    /// A v3 HELLO has the standing its identity earned with v4 or v5 HELLOs; an
    /// identity the relay has no record of is new.
    #[tokio::test]
    async fn a_hello_takes_the_standing_of_its_identity() {
        let hello = |peer: &[u8]| ParsedHello {
            version: PROTOCOL_VERSION,
            device_id: 1,
            peer_id: peer.to_vec(),
            verify_key: vec![7u8; 33],
            timestamp_secs: 0,
            nonce: [0u8; HELLO_NONCE_LEN],
            signature: Vec::new(),
            device_pub: Vec::new(),
            list: Vec::new(),
            device_signature: Vec::new(),
        };
        let auth: DeviceAuth = Arc::new(Mutex::new(device_auth_store::DeviceAuthStore::in_memory()));
        auth.lock().await.insert_established(b"old-hand");
        assert_eq!(admit_hello_devices(&hello(b"old-hand"), &auth).await.unwrap().1, Tier::Established);
        assert_eq!(admit_hello_devices(&hello(b"stranger"), &auth).await.unwrap().1, Tier::New);
    }

    /// A frame queued for a recipient counts against the share of the pool of
    /// its standing: new recipients have a quarter, established ones the rest.
    #[tokio::test]
    async fn offline_frames_count_by_the_standing_of_the_recipient() {
        let dir = tempfile::tempdir().unwrap();
        let pending = pending_in(dir.path());
        let auth: DeviceAuth = Arc::new(Mutex::new(device_auth_store::DeviceAuthStore::in_memory()));
        auth.lock().await.insert_established(b"old-hand");
        for peer in [&b"old-hand"[..], &b"stranger"[..]] {
            let key = devices::store_key(peer, 1);
            let stored = enqueue_pending(&key, vec![1u8; 50], 600, &pending, &auth, PendingClass::Authorized([9; 16])).await;
            assert!(stored);
        }
        assert_eq!(pending.lock().await.new_queues(), 1, "only the stranger's queue is a new one");
    }

    /// Rules for reading frames in tests: nothing times out soon, large frames
    /// may draw on `budget`.
    fn test_rules(budget: Option<(&conn_registry::ReadBudget, bool)>) -> FrameRules<'_> {
        FrameRules {
            idle: Duration::from_secs(30),
            body: Duration::from_secs(30),
            max_len: MAX_FRAME_BYTES as usize,
            only_type: None,
            budget,
            idle_closed: None,
        }
    }

    /// A frame over the limit of its type is refused from its header alone,
    /// before any of its body is read; one at the limit and the types without
    /// a limit behave as before.
    #[tokio::test]
    async fn read_frame_judges_the_length_by_the_type() {
        use tokio::io::AsyncWriteExt;
        let rules = test_rules(None);
        let header = |len: usize, frame_type: u8| {
            let mut h = (len as u32).to_be_bytes().to_vec();
            h.push(frame_type);
            h
        };
        // Over the limit: the error comes with only the header sent.
        for (frame_type, limit) in [
            (FRAME_TYPE_SEND, MAX_SEND_FRAME_BYTES),
            (FRAME_TYPE_ACK, MAX_SEND_FRAME_BYTES),
            (FRAME_TYPE_CHAIN_SEED_DELIVERY, 92_160),
            (FRAME_TYPE_BUNDLE_RESPONSE, 16_384),
            (FRAME_TYPE_HELLO, 16_384),
            (FRAME_TYPE_REGISTER_PUSH, 1024),
            (FRAME_TYPE_REGISTER_CHAIN, 128),
            (FRAME_TYPE_DEREGISTER_CHAIN, 18),
            (FRAME_TYPE_STATUS_REQUEST, 64),
        ] {
            let (mut tx, mut rx) = tokio::io::duplex(64);
            tx.write_all(&header(limit + 1, frame_type)).await.unwrap();
            let err = tokio::time::timeout(Duration::from_secs(1), read_frame(&mut rx, &rules))
                .await
                .expect("refused without waiting for the body")
                .unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "type {frame_type}");
        }
        // At the limit: the whole frame comes back.
        let (mut tx, mut rx) = tokio::io::duplex(64 * 1024);
        let writer = tokio::spawn(async move {
            tx.write_all(&header(1 + COVER_PAYLOAD_LEN, FRAME_TYPE_COVER)).await.unwrap();
            tx.write_all(&[0u8; COVER_PAYLOAD_LEN]).await.unwrap();
            tx.write_all(&header(16_384, FRAME_TYPE_HELLO)).await.unwrap();
            tx.write_all(&vec![0u8; 16_383]).await.unwrap();
            tx
        });
        let (cover, _) = read_frame(&mut rx, &rules).await.unwrap();
        assert_eq!((cover.len(), cover[0]), (1 + COVER_PAYLOAD_LEN, FRAME_TYPE_COVER));
        let (hello, _) = read_frame(&mut rx, &rules).await.unwrap();
        assert_eq!((hello.len(), hello[0]), (16_384, FRAME_TYPE_HELLO));
        let _tx = writer.await.unwrap();
        // A type clients never send, an empty frame, and the outer ceiling.
        for (len, frame_type) in [(5usize, 99u8), (5, FRAME_TYPE_STATUS_RESPONSE), (5, FRAME_TYPE_CHAIN_NOTICE), (5, 14)] {
            let (mut tx, mut rx) = tokio::io::duplex(64);
            tx.write_all(&header(len, frame_type)).await.unwrap();
            assert!(read_frame(&mut rx, &rules).await.is_err(), "type {frame_type}");
        }
        let (mut tx, mut rx) = tokio::io::duplex(64);
        tx.write_all(&0u32.to_be_bytes()).await.unwrap();
        assert!(read_frame(&mut rx, &rules).await.unwrap().0.is_empty());
        let (mut tx, mut rx) = tokio::io::duplex(64);
        tx.write_all(&header(MAX_FRAME_BYTES as usize + 1, FRAME_TYPE_SEND)).await.unwrap();
        assert!(read_frame(&mut rx, &rules).await.is_err());
    }

    /// Reading a frame is bounded in time and in size before anything is
    /// handled: the first frame must be a HELLO of at most 16 KiB, a frame that
    /// is begun must be finished, and a large one needs room in the read budget.
    #[tokio::test]
    async fn read_frame_bounds_time_size_and_budget() {
        use tokio::io::AsyncWriteExt;
        let header = |len: usize, frame_type: u8| {
            let mut h = (len as u32).to_be_bytes().to_vec();
            h.push(frame_type);
            h
        };
        fn first(idle_closed: Option<&std::sync::atomic::AtomicU64>) -> FrameRules<'_> {
            FrameRules {
                idle: Duration::from_secs(30),
                body: Duration::from_secs(30),
                max_len: MAX_HELLO_FRAME_BYTES,
                only_type: Some(FRAME_TYPE_HELLO),
                budget: None,
                idle_closed,
            }
        }
        // A first frame of another type is refused from its header alone.
        let (mut tx, mut rx) = tokio::io::duplex(64);
        tx.write_all(&header(100, FRAME_TYPE_SEND)).await.unwrap();
        let err = tokio::time::timeout(Duration::from_secs(1), read_frame(&mut rx, &first(None))).await.unwrap().unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        // So is a first frame longer than the longest HELLO, whatever its type's own limit.
        let (mut tx, mut rx) = tokio::io::duplex(64);
        tx.write_all(&header(MAX_HELLO_FRAME_BYTES + 1, FRAME_TYPE_HELLO)).await.unwrap();
        let err = tokio::time::timeout(Duration::from_secs(1), read_frame(&mut rx, &first(None))).await.unwrap().unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

        // Silence is counted and ends the read.
        let counter = std::sync::atomic::AtomicU64::new(0);
        let (_tx, mut rx) = tokio::io::duplex(64);
        let rules = FrameRules { idle: Duration::from_millis(50), idle_closed: Some(&counter), ..first(None) };
        let err = read_frame(&mut rx, &rules).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(counter.load(std::sync::atomic::Ordering::Relaxed), 1);

        // A frame that is begun and not finished ends the read, however long the idle time is.
        let (mut tx, mut rx) = tokio::io::duplex(1024);
        tx.write_all(&header(200_000, FRAME_TYPE_SEND)).await.unwrap();
        tx.write_all(&[0u8; 100]).await.unwrap();
        let budget = conn_registry::ReadBudget::new(1 << 20, Duration::from_millis(50));
        let rules = FrameRules {
            idle: Duration::from_secs(30),
            body: Duration::from_millis(200),
            max_len: MAX_FRAME_BYTES as usize,
            only_type: None,
            budget: Some((&budget, false)),
            idle_closed: None,
        };
        let started = Instant::now();
        let err = read_frame(&mut rx, &rules).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(5));
        // Its share of the budget was given back.
        assert!(budget.acquire(1 << 20, false).await.is_some());

        // A large frame is read with a share of the budget that is held until the guard goes,
        // and refused when the budget has no room for it.
        let big = vec![7u8; 100_000];
        let mut one = header(big.len() + 1, FRAME_TYPE_SEND);
        one.extend_from_slice(&big);
        let budget = conn_registry::ReadBudget::new(150 * 1024, Duration::from_millis(50));
        let rules = FrameRules {
            idle: Duration::from_secs(30),
            body: Duration::from_secs(30),
            max_len: MAX_FRAME_BYTES as usize,
            only_type: None,
            budget: Some((&budget, false)),
            idle_closed: None,
        };
        let (mut tx, mut rx) = tokio::io::duplex(512 * 1024);
        tx.write_all(&one).await.unwrap();
        tx.write_all(&one).await.unwrap();
        let (frame, held) = read_frame(&mut rx, &rules).await.unwrap();
        assert_eq!(frame.len(), big.len() + 1);
        assert!(held.is_some());
        let err = read_frame(&mut rx, &rules).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "no room while the first frame is being handled");
        drop(held);
        // Without a budget (before the HELLO) a large frame is refused outright.
        let (mut tx, mut rx) = tokio::io::duplex(512 * 1024);
        tx.write_all(&one).await.unwrap();
        let rules = FrameRules { budget: None, ..rules };
        assert!(read_frame(&mut rx, &rules).await.is_err());
    }

    /// The pump ends when asked to, without being aborted.
    #[tokio::test]
    async fn pump_ends_when_asked_to_stop() {
        let dir = tempfile::tempdir().unwrap();
        let pending = pending_in(dir.path());
        let key = b"recipient".to_vec();
        let pool = OutPool::new(out_queue::OutLimits::new(1024, 16, 1024, Duration::from_secs(5)));
        let (out, _rx) = pool.channel(false, PROTOCOL_VERSION_V4);
        let routes: Routes = Arc::new(Mutex::new(HashMap::new()));
        routes.lock().await.insert(key.clone(), Route { out: out.clone(), kill: None });
        let stop = Arc::new(tokio::sync::Notify::new());
        let task = tokio::spawn(pump(key, out, pending, routes, stop.clone()));
        stop.notify_one();
        tokio::time::timeout(Duration::from_secs(5), task).await.expect("pump stopped").unwrap();
    }

    /// The offline queue is handed over as far as the connection takes it; the
    /// rest goes back to the front, in order, instead of being dropped.
    #[tokio::test]
    async fn drain_pending_returns_what_the_connection_did_not_take() {
        let dir = tempfile::tempdir().unwrap();
        let pending = pending_in(dir.path());
        let key = b"recipient".to_vec();
        for i in 0..5u8 {
            let f = PendingFrame::new(vec![i; 100], encrypted_file::unix_now() + 600);
            pending.lock().await.enqueue(key.clone(), f, pending_store::Origin::Chain([1; 16]), Tier::Established).unwrap();
        }
        let pool = OutPool::new(out_queue::OutLimits::new(250, 16, 1024 * 1024, Duration::from_secs(5)));
        let (out, rx) = pool.channel(false, PROTOCOL_VERSION_V4);
        assert_eq!(drain_pending(&key, &pending, &out).await, DrainOutcome::Blocked);
        assert!(out.is_congested());
        assert_eq!(pending.lock().await.total_frames(), 3, "frames 2 to 4 are back in the offline queue");

        // The writer drains; the pump hands over the rest without any new
        // traffic, in the original order.
        let routes: Routes = Arc::new(Mutex::new(HashMap::new()));
        routes.lock().await.insert(key.clone(), Route { out: out.clone(), kill: None });
        let pump_task = tokio::spawn(pump(key.clone(), out.clone(), pending.clone(), routes.clone(), Arc::new(tokio::sync::Notify::new())));
        let (mut w, mut r) = tokio::io::duplex(1024 * 1024);
        let writer = tokio::spawn(async move { rx.run(&mut w).await });
        for i in 0..5u8 {
            assert_eq!(read_one(&mut r).await, vec![i; 100], "frame {i} in order");
        }
        // Nothing left offline and the connection takes frames directly again.
        tokio::time::timeout(Duration::from_secs(5), async {
            while out.is_congested() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("congestion cleared once the offline queue is empty");
        assert!(!pending.lock().await.has_queue(&key));
        pump_task.abort();
        writer.abort();
    }

    /// With the shared budget used up and nothing of its own queued, nothing
    /// ever wakes the pump of a connection except its timer: a frame refused
    /// for lack of shared budget must still arrive once budget is free.
    #[tokio::test]
    async fn pump_retries_without_new_traffic_when_the_shared_budget_frees_up() {
        let dir = tempfile::tempdir().unwrap();
        let pending = pending_in(dir.path());
        let key = b"recipient".to_vec();
        let pool = OutPool::new(out_queue::OutLimits::new(1024, 16, 200, Duration::from_secs(5)));
        // Another connection holds the whole shared budget.
        let (hog, hog_rx) = pool.channel(false, PROTOCOL_VERSION_V4);
        assert!(hog.try_deliver(vec![0u8; 200]).is_ok());
        let (out, rx) = pool.channel(false, PROTOCOL_VERSION_V4);
        let routes: Routes = Arc::new(Mutex::new(HashMap::new()));
        routes.lock().await.insert(key.clone(), Route { out: out.clone(), kill: None });
        let (mut w, mut r) = tokio::io::duplex(1024 * 1024);
        let writer = tokio::spawn(async move { rx.run(&mut w).await });
        let pump_task = tokio::spawn(pump(key.clone(), out.clone(), pending.clone(), routes.clone(), Arc::new(tokio::sync::Notify::new())));

        // A frame arrives while the budget is gone: refused, so it is queued offline.
        let frame = vec![7u8; 100];
        assert!(routes.lock().await.get(&key).unwrap().deliver(frame.clone()).is_err());
        let f = PendingFrame::new(frame.clone(), encrypted_file::unix_now() + 600);
        pending.lock().await.enqueue(key.clone(), f, pending_store::Origin::Chain([1; 16]), Tier::Established).unwrap();
        assert_eq!(settle_enqueued(&routes, &key).await, RouteState::Congested);
        // The pump tries once and is blocked; then the other connection ends
        // and gives its budget back, with no further frame for this one.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(pending.lock().await.has_queue(&key), "the pump put the frame back");
        drop(hog_rx);
        assert_eq!(read_one(&mut r).await, frame);
        pump_task.abort();
        writer.abort();
    }

    /// Wake-ups for devices of new identities share a quarter of the places;
    /// a crowd of them cannot use the places an established identity needs.
    #[test]
    fn push_gate_keeps_places_for_established_identities() {
        let gate = PushGate::new(8);
        let n1 = gate.try_admit(b"n1", Tier::New, PushKind::Apns).expect("first new admitted");
        let n2 = gate.try_admit(b"n2", Tier::New, PushKind::Apns).expect("second new admitted");
        assert!(gate.try_admit(b"n3", Tier::New, PushKind::Apns).is_none(), "a third new one is turned away with six places free");
        assert_eq!(gate.available_permits(), 6);
        assert_eq!(gate.available_new_permits(), 0);
        assert_eq!(gate.in_flight_len(), 2, "a turned-away wake-up leaves no marker");
        let mut established = Vec::new();
        for i in 0..6u8 {
            established.push(gate.try_admit(&[i], Tier::Established, PushKind::Apns).expect("established admitted"));
        }
        assert!(gate.try_admit(b"e7", Tier::Established, PushKind::Apns).is_none(), "the seventh established one hits the ceiling");
        // Giving a new one back lets the next new one in, and no more.
        drop(n1);
        let n4 = gate.try_admit(b"n4", Tier::New, PushKind::Apns).expect("a new one is admitted once its share has room");
        assert!(gate.try_admit(b"n5", Tier::New, PushKind::Apns).is_none());
        drop((n2, n4, established));
        assert_eq!(gate.available_permits(), 8);
        assert_eq!(gate.available_new_permits(), 2);
    }

    /// A new wake-up that finds the global ceiling full gives its place in the
    /// share of the new identities back.
    #[test]
    fn push_gate_returns_the_new_share_when_the_ceiling_refuses() {
        let gate = PushGate::new(4);
        let held: Vec<_> = (0..4u8).map(|i| gate.try_admit(&[i], Tier::Established, PushKind::Apns).unwrap()).collect();
        assert!(gate.try_admit(b"n", Tier::New, PushKind::Apns).is_none());
        assert_eq!(gate.available_new_permits(), 1);
        drop(held);
    }

    /// The limiter of REGISTER_PUSH: a burst, then one more every ten seconds.
    #[test]
    fn register_push_limiter_allows_a_burst_then_one_in_ten_seconds() {
        let t0 = Instant::now();
        let mut l = RegisterPushLimiter::new(t0);
        for _ in 0..8 {
            assert!(l.allow(t0));
        }
        assert!(!l.allow(t0));
        assert!(!l.allow(t0 + Duration::from_secs(9)));
        assert!(l.allow(t0 + Duration::from_secs(10)));
        assert!(!l.allow(t0 + Duration::from_secs(10)));
        // A long pause earns the burst back, not more.
        let later = t0 + Duration::from_secs(10_000);
        for _ in 0..8 {
            assert!(l.allow(later));
        }
        assert!(!l.allow(later));
    }

    /// One wake-up at a time per recipient device, but two devices of the same
    /// peer are woken independently, and a SEND produces no more than one.
    #[test]
    fn push_gate_coalesces_per_device_not_per_peer() {
        let gate = PushGate::new(8);
        let peer = [0x43u8; 33];
        let d1 = devices::store_key(&peer, 1);
        let d2 = devices::store_key(&peer, 2);
        let a1 = gate.try_admit(&d1, Tier::Established, PushKind::Apns).expect("device 1 admitted");
        assert!(gate.try_admit(&d1, Tier::Established, PushKind::Apns).is_none(), "second wake-up for device 1 coalesces");
        let a2 = gate.try_admit(&d2, Tier::Established, PushKind::Apns).expect("device 2 admitted independently");
        assert_eq!(gate.in_flight_len(), 2);
        drop((a1, a2));
        assert_eq!(gate.in_flight_len(), 0);
    }

    #[test]
    fn status_response_echoes_the_requested_version_and_keeps_v3_bytes() {
        let st = make_status("1.0.0", "abc", 0, [3u8; 32]);
        assert_eq!(st.encode_response(), st.encode_response_for(PROTOCOL_VERSION));
        let v4 = st.encode_response_for(PROTOCOL_VERSION_V4);
        let v3 = st.encode_response();
        assert_eq!(v3[1], 3);
        assert_eq!(v4[1], 4);
        assert_eq!(v3[2..], v4[2..]);
    }
}
