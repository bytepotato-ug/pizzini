// Swift counterpart to the Rust dev relay (relay/src/main.rs). Speaks the
// same length-prefixed framing: 4-byte BE length + payload.
//
// Frames are dumb byte shuttles. Everything ferried inside is already
// libsignal-encrypted; this layer doesn't touch crypto.
//
// DEV ONLY — sim ↔ phone over LAN. Production transport is Tor.

import Foundation
import Network
import os
import PizziniTor

/// Debug logger for the relay-client transport phases (Tor bootstrap
/// gate → HS-descriptor prime → SOCKS5 handshake → HELLO). Filter
/// for it in Console.app via `subsystem:app.pizzini.relay`. Pairs
/// with `subsystem:app.pizzini.tor` for the full cold-start picture.
private let relayLog = Logger(subsystem: "app.pizzini.relay", category: "connect")

/// Snapshot of the running relay binary's identity.
/// Returned by `RelayClient.requestStatus()` and delivered to the
/// host via `relayClient(_:didReceiveStatus:)`. The host shows it
/// in Settings and (eventually) compares against an
/// operator-signed transparency-log entry.
public struct RelayStatus: Sendable, Equatable {
    /// Protocol version the relay implements. Must match the
    /// client's `HELLO` signing tag major version — a divergence
    /// means a relay upgrade hasn't shipped to clients yet.
    public let protocolVersion: UInt8
    /// "Was the working tree dirty when this binary was built?"
    /// 0 = clean (reproducible-build eligible), 1 = dirty (dev
    /// build), 2 = unknown (built outside a git checkout).
    public let gitDirty: UInt8
    /// `CARGO_PKG_VERSION` from the build, e.g. `"0.0.0"`.
    public let crateVersion: String
    /// Hex SHA of the source commit. 40 chars in a normal build;
    /// `"unknown"` when the relay was built outside a git checkout.
    public let gitSha: String
    /// SHA-256 of the running binary, computed by the relay at
    /// startup. 32 bytes. Compare against
    /// `sha256sum target/release/pizzini-relay` from
    /// `scripts/build-relay-release.sh`.
    public let binarySha256: Data
}

public protocol RelayClientDelegate: AnyObject, Sendable {
    /// Connection state crossed a meaningful threshold.
    func relayClient(_ client: RelayClient, didChange state: RelayClient.State)
    /// A SEND v2 frame arrived. The payload is the sealed-sender envelope
    /// bytes — feed straight to `Session.decryptSealed`. The host owns
    /// dedup on the unwrapped 16-byte message_id.
    func relayClient(_ client: RelayClient, didReceiveSealedSend sealedCiphertext: Data)
    /// An ACK frame arrived. The payload is itself a sealed-sender
    /// envelope; the inner plaintext begins with `Self.ackMarker` followed
    /// by the 16-byte message_id of the SEND being acked.
    func relayClient(_ client: RelayClient, didReceiveAck sealedCiphertext: Data)
    /// Peer asked us for a fresh PreKey bundle to PQXDH with.
    func relayClient(_ client: RelayClient, didReceiveBundleRequestFrom fromPeer: Data)
    /// Peer answered our earlier `requestBundle` with the bundle bytes.
    func relayClient(
        _ client: RelayClient,
        didReceiveBundleFrom fromPeer: Data,
        bundle: Data
    )
    /// Relay answered our `requestStatus()` with the
    /// running binary's self-attestation snapshot.
    func relayClient(_ client: RelayClient, didReceiveStatus status: RelayStatus)
    /// The relay told us why it did not accept a chain registration (or a token we hold). `chainID` is the relay-scoped
    /// id we registered. A diagnostic, not a promise: the relay drops hints when its per-connection budget is spent.
    /// The default implementation ignores it.
    func relayClient(_ client: RelayClient, didReceiveChainNotice reason: UInt8, chainID: Data)
    /// A `FRAME_TYPE_CHAIN_SEED_DELIVERY` arrived. The payload is a
    /// sealed-sender envelope — feed straight to
    /// `Session.decryptSealed`. The host MUST verify the inner kind
    /// is `chainSeedDelivery` and reject any other kind (this frame
    /// type is a no-token pipe and must not be abused for general
    /// envelopes). The host also enforces the contact-gate on the
    /// sealed cert before installing chain state.
    func relayClient(
        _ client: RelayClient,
        didReceiveChainSeedFrom fromPeer: Data,
        sealedCiphertext: Data
    )
    /// Version 4 forms of the three callbacks above that name the sending
    /// device (docs/PROTOCOL.md 7.13.3). On a version 3 connection `fromDevice`
    /// is 1. The defaults forward to the callbacks without a device.
    func relayClient(_ client: RelayClient, didReceiveBundleRequestFrom fromPeer: Data, fromDevice: UInt8)
    func relayClient(_ client: RelayClient, didReceiveBundleFrom fromPeer: Data, fromDevice: UInt8, bundle: Data)
    func relayClient(_ client: RelayClient, didReceiveChainSeedFrom fromPeer: Data, fromDevice: UInt8, sealedCiphertext: Data)
    /// A connection that had sent a version 4 HELLO ended before the relay sent
    /// one single frame. A relay that only speaks version 3 behaves exactly
    /// like this, and so does a refused HELLO of any other kind (7.13.10).
    func relayClient(_ client: RelayClient, helloV4EndedWithoutAnyFrame: Bool)
    /// The relay refused the HELLO because it remembers a different post-quantum identity for this account (docs/PROTOCOL.md
    /// 7.14.5a). `reason`: 1 another identity is pinned, 2 a HELLO without one for a pinned account, 3 the relay's table is
    /// full, 4 the relay requires a version 5 HELLO and this device has no post-quantum identity yet. `daysUntilLapse`: whole days until the relay forgets the pinned identity if it stops connecting (0 unknown).
    func relayClient(_ client: RelayClient, pqIdentityRefused reason: UInt8, daysUntilLapse: UInt8)
}

/// Default no-op so existing delegate implementations don't have
/// to handle the new STATUS callback until they're ready. The
/// host can override to surface the snapshot in Settings.
public extension RelayClientDelegate {
    func relayClient(_ client: RelayClient, didReceiveBundleRequestFrom fromPeer: Data, fromDevice: UInt8) {
        relayClient(client, didReceiveBundleRequestFrom: fromPeer)
    }
    func relayClient(_ client: RelayClient, didReceiveBundleFrom fromPeer: Data, fromDevice: UInt8, bundle: Data) {
        relayClient(client, didReceiveBundleFrom: fromPeer, bundle: bundle)
    }
    func relayClient(_ client: RelayClient, didReceiveChainSeedFrom fromPeer: Data, fromDevice: UInt8, sealedCiphertext: Data) {
        relayClient(client, didReceiveChainSeedFrom: fromPeer, sealedCiphertext: sealedCiphertext)
    }
    func relayClient(_ client: RelayClient, helloV4EndedWithoutAnyFrame: Bool) {}
    func relayClient(_ client: RelayClient, pqIdentityRefused reason: UInt8, daysUntilLapse: UInt8) {}
    func relayClient(_ client: RelayClient, didReceiveStatus status: RelayStatus) {}
    func relayClient(
        _ client: RelayClient,
        didReceiveChainSeedFrom fromPeer: Data,
        sealedCiphertext: Data
    ) {}
    func relayClient(_ client: RelayClient, didReceiveChainNotice reason: UInt8, chainID: Data) {}
}

public final class RelayClient: @unchecked Sendable {
    public enum State: Sendable, Equatable {
        case idle
        /// Connecting to a .onion target — Tor bootstrap is in flight.
        /// `progress` is the latest `BOOTSTRAP PROGRESS=N` value the
        /// embedded daemon emitted (0–100). The UI surfaces this as
        /// "Connecting to Tor… N%". Transitions to `.connecting` once
        /// the SOCKS5 handshake begins and to `.connected` once the
        /// relay HELLO completes.
        case connectingToTor(progress: Int)
        case connecting
        case connected
        case failed(String)
    }

    /// On-the-wire protocol version negotiated in HELLO. Bumped from 1
    /// when sealed-sender SEND/ACK landed; v1 relays/clients reject.
    /// Protocol v3 added the F-203 HELLO possession proof — every HELLO
    /// frame now carries `timestamp_be_u64 || u16 nonce_len + nonce16
    /// || u16 sig_len + sig64`, where `sig` is the IdentityKey's Ed25519
    /// signature over `b"pizzini.hello.v3" || peer_id || verify_key ||
    /// timestamp_be || nonce`. Relay verifies against the IdentityKey
    /// extracted from `peer_id`.
    public static let protocolVersion: UInt8 = 3
    /// Domain-separation tag for the HELLO signing payload. MUST match
    /// `HELLO_SIGNING_TAG` in `relay/src/main.rs`.
    /// Domain-separated HELLO signing tag. Includes the
    /// protocol version so a captured signature can't be reinterpreted
    /// under a different wire version. Must match
    /// `HELLO_SIGNING_TAG` in `relay/src/main.rs`.
    private static let helloSigningTag = Data("pizzini.hello.v3".utf8)
    private static let helloNonceLen = 16

    /// Inner-plaintext type byte. Sealed envelope contents always start
    /// with one of these so the receiver can dispatch without parsing
    /// ambiguous prefixes that could collide with user-typed text.
    public enum InnerEnvelopeKind: UInt8 {
        case chat = 0x01
        case ack = 0x02
        // 0x03 was tokenRefillRequest in v1; no longer in use under
        // hash-chained delivery tokens. v2 chain seeds ride
        // `chainSeedDelivery` (0x0B), refresh is initiated via
        // BUNDLE_REQUEST instead of a sealed refill ping.
        case readReceipt = 0x04
        /// Chunked file transfer (Phase 2). Each chunk rides a *separate*
        /// sealed envelope (its own per-chunk replay nonce + delivery
        /// token), but the inner plaintext carries a 16-byte
        /// `attachmentId` shared across the whole file so the receiver
        /// can reassemble. See `FileChunkEnvelope` in the iOS app for
        /// the exact wire layout. Chosen over a relay-layer chunked-
        /// frame type because adding a new outer frame would leak chunk
        /// count + total size to the relay; sealed-sender hides them.
        case fileChunk = 0x05
        /// Group chat (Phase 6). Body: `groupId(16) ‖ SenderKeyMessage`.
        /// Sender encrypts plaintext once via libsignal `group_encrypt`
        /// and broadcasts the resulting ciphertext as N independent
        /// pairwise sealed-sender envelopes, one per group recipient.
        /// The relay sees N independent 1:1 sends with opaque payloads
        /// and learns nothing about group membership.
        case groupChat = 0x06
        /// Group sender-key distribution (Phase 6). Body:
        /// `groupId(16) ‖ SenderKeyDistributionMessage`. Shipped 1:1
        /// from a group member to each recipient when they enrol or
        /// rotate their sender-key chain. Carries the chain key plus
        /// the operator's distribution_id; the recipient feeds it to
        /// `process_sender_key_distribution_message` to install the
        /// chain and later decrypt that operator's `groupChat` output.
        case groupKeyDistribution = 0x07
        /// Signed group operation (Phase 6). Body: the wire bytes of
        /// a `GroupOp` (op-version-1 header + 64-byte XEd25519
        /// signature). Broadcast to every current and incoming group
        /// member so each device's `ChatGroup` can replay the op log
        /// and converge on the same membership / role / chain-id
        /// state. See `GroupOp.swift` for the exact wire format.
        case groupOp = 0x08
        /// Signed group-state bootstrap (Phase 6, slice 4). Body:
        /// `groupId(16) ‖ GroupBootstrap bytes`. Sent by an inviting
        /// admin alongside the `AddMember` op so a newcomer can
        /// reconstruct local `ChatGroup` state (members, current
        /// epoch, last digest, name) without replaying the op chain.
        /// Trust anchor: the receiver verifies (a) the embedded
        /// signature, (b) the immediate sealed-sender is the bootstrap
        /// operator (no forwarding), and (c) the operator is in the
        /// receiver's 1:1 contacts. Without all three, the bootstrap
        /// is dropped — the same trust gate as the Create op.
        case groupBootstrap = 0x09
        /// Group chunked file transfer. Body: `groupId(16) ‖
        /// group_encrypt(FileChunkEnvelope bytes)`. Sender encrypts
        /// each chunk's `FileChunkEnvelope` payload once via libsignal
        /// `group_encrypt` against the local sender-key chain, then
        /// fans out the result as N independent pairwise sealed-sender
        /// envelopes, one per active member. The plaintext envelope
        /// re-uses the 1:1 `FileChunkEnvelope` codec so the
        /// `attachmentId`, total size, chunk index/count, mime, and
        /// filename are still hidden from the relay; what's sealed at
        /// the group layer is the `SenderKeyMessage` carrying the
        /// envelope bytes. Trust gates on receive mirror `groupChat`
        /// (CRITICAL-2): only chunks from active members of the named
        /// group are decrypted; pending-invitation groups advance the
        /// chain but render nothing.
        case groupFileChunk = 0x0A
        /// Delivery-token v2 chain-seed delivery. Body: an 88-byte
        /// `HashChainToken.Chain` binary form (chainID(16) ‖ seed(32)
        /// ‖ root(32) ‖ length(4 BE) ‖ nextIndex(4 BE)) where
        /// `nextIndex == 1`. Sent from the recipient (who minted the
        /// chain and registered the root with the relay) to the
        /// sender (who installs it as the outbound chain for messages
        /// to this peer). Replaces the v1 `TOKEN_ISSUE` 1024-token
        /// fan-out shipped over the unsealed wire frame — chain-seed
        /// delivery rides the Double Ratchet, so the relay never sees
        /// the registration step.
        case chainSeedDelivery = 0x0B
        /// Audit M1: proactive chain rotation request. Empty body —
        /// the very fact of the envelope (with valid sealed cert) is
        /// the signal. Sent from the chain *consumer* (the sender
        /// whose outbound chain crossed `Chain.shouldRotate`, ~80%
        /// used) to the chain *owner* (the peer who minted it), via
        /// a regular sealed SEND that burns ONE remaining token. The
        /// recipient mints a fresh chain and ships the seed via the
        /// dedicated `FRAME_TYPE_CHAIN_SEED_DELIVERY` wire frame
        /// (no-token pipe), subject to its own short cooldown
        /// (`Contact.chainRefreshCooldown`, 30 min) — NOT the 6 h
        /// `chainServeCooldown` that gates the bundle-coupled path.
        ///
        /// Pre-M1 peers (don't know 0x0C) surface a "Received an
        /// unknown envelope (0x0c) — possible client mismatch."
        /// system row but otherwise keep working; the chain
        /// eventually exhausts and the existing reactive
        /// `refreshChainAndQueue` path takes over via the heavier
        /// BUNDLE_REQUEST flow. The pre-M1 fallback is acceptable
        /// because BLAKE3 chains are ~16 384 tokens / per direction,
        /// so the reactive path fires roughly once a year per
        /// contact at normal volume.
        case chainRefreshRequest = 0x0C
        /// Reply (Phase 2). Body: `[16] target_id || utf8 text`. Shown as
        /// a normal message that quotes the target. Sealed like chat and
        /// acknowledged like chat. Pre-Phase-2 peers show an unknown
        /// envelope row.
        case reply = 0x0D
        /// Edit (Phase 2). Body: `[16] target_id || utf8 new text`.
        /// Receivers accept it only from the author of the target, within
        /// 48 hours of the original.
        case edit = 0x0E
        /// Delete for everyone (Phase 2). Body: `[16] target_id`. Same
        /// author and window rules as edit; the target becomes a
        /// tombstone and its attachment bytes are erased.
        case deleteForEveryone = 0x0F
        /// Reaction (Phase 2). Body: `[16] target_id || u8 len || utf8
        /// emoji`. `len == 0` removes the sender's reaction.
        case reaction = 0x10
        /// Group message action (Phase 2). Body: `groupId(16) ‖
        /// SenderKeyMessage` whose plaintext is a versioned action tag
        /// (see `MessageActionCodec.encodeGroupPlaintext` in the app).
        /// A separate kind rather than a tag inside `groupChat`
        /// plaintext, which has no type byte and would show a tagged
        /// action as garbage text on an older client.
        case groupAction = 0x11
        /// Session refresh (docs/DEVICES-AND-BACKUP.md section 1, PROTOCOL.md
        /// 11.8). Empty body. Sent as a PreKey message right after the sender
        /// fetched the peer's pre-key bundle, because the sender could not
        /// decrypt the peer's ratchet messages (lost or restored state). It
        /// travels on the no-token chain-seed frame. A receiver only acts on
        /// it when it arrived as a PreKey message.
        case sessionRefresh = 0x12
        /// Signed device list of the sender's account (docs/PROTOCOL.md 11.9).
        /// Accepted only from the owner's device 1.
        case deviceList = 0x13
        /// Copy of a message another device of OUR account sent (11.9).
        case sentTranscript = 0x14
        /// "Read up to here" from another device of our account (11.9).
        case readSync = 0x15
        /// A change of account level state made on another device of our own
        /// account: contact, block, chat cleared, group decision, settings (11.9).
        case accountSync = 0x16
        /// The sender's post-quantum identity certificate (docs/PROTOCOL.md 11.11), exactly 5371 bytes. Sent once to a
        /// contact that announced it understands post-quantum identities. The receiver pins it on first use, or checks it
        /// against the fingerprint of the card it scanned.
        case pqIdentity = 0x17
        /// A device list together with its post-quantum attestation (docs/PROTOCOL.md 11.12): the classical signed list and the
        /// attestation of its devices under `Q_list`, about 9 KB. Sent to a contact that announced it understands it and to our own
        /// linked devices; never through the relay's list store.
        case pqDeviceList = 0x18
    }
    private static let frameTypeHello: UInt8 = 1
    private static let frameTypeSend: UInt8 = 2
    private static let frameTypeBundleRequest: UInt8 = 3
    private static let frameTypeBundleResponse: UInt8 = 4
    private static let frameTypeRegisterPush: UInt8 = 5
    private static let frameTypeAck: UInt8 = 6
    // 7 was FRAME_TYPE_TOKEN_ISSUE in v1; removed alongside hash-chain
    // token cutover. The wire slot is reserved — don't reuse for an
    // unrelated frame type without a matching relay-side decision.
    /// Client → relay "what build are you running?". Empty
    /// payload (just the frame type). Match `FRAME_TYPE_STATUS_REQUEST`
    /// in `relay/src/main.rs`.
    /// Relay to client only: the refusal notice of docs/PROTOCOL.md 7.14.5a (`u8 reason`, `u8 days`), sent before the relay
    /// closes a connection whose HELLO its post-quantum pin refused. Match `FRAME_TYPE_REFUSED` in `relay/src/pq_pin_store.rs`.
    private static let frameTypeRefused: UInt8 = 14
    /// What `state` says after such a refusal (the host shows its own, calmer text from the delegate call). Reason 4 means the
    /// relay requires this account's post-quantum identity and this device has none yet, which is not a pin mismatch.
    public static func refusedStateText(reason: UInt8) -> String {
        if reason == 4 {
            return "This relay needs this account's post-quantum identity. This device does not have it yet."
        }
        return "This relay remembers a different post-quantum identity for this account."
    }
    /// The refusal the current connection ended with, if any: `reason` and whole `days` until the relay's pin lapses.
    public private(set) var pqRefusal: (reason: UInt8, days: UInt8)?
    private static let frameTypeStatusRequest: UInt8 = 8
    /// Relay → client response carrying crate version, git SHA,
    /// dirty bit, and binary SHA-256. Match
    /// `FRAME_TYPE_STATUS_RESPONSE` in `relay/src/main.rs`.
    private static let frameTypeStatusResponse: UInt8 = 9
    /// Width of the binary SHA-256 the relay reports. Locked at 32
    /// bytes; the relay sends a length byte preceding the digest
    /// so a future hash bump (e.g. SHA-512) lands without
    /// disturbing this client.
    private static let statusBinHashLen: Int = 32
    /// Pacing pass: cover-traffic frame. Body is exactly
    /// `coverPayloadLen` random bytes. The relay receives + drops.
    /// Match `FRAME_TYPE_COVER` in `relay/src/main.rs`.
    private static let frameTypeCover: UInt8 = 10
    /// Client → relay request to drop our APNs device token from the
    /// relay's persistent push-token store. Empty body. Sent by the
    /// host when a different relay is elected push-primary so the
    /// previous primary stops emitting duplicate APNs wake-ups.
    /// Match `FRAME_TYPE_DEREGISTER_PUSH` in `relay/src/main.rs`.
    private static let frameTypeDeregisterPush: UInt8 = 11
    /// v2 delivery-token chain registration. Body:
    /// `chain_id(16) ‖ root(32) ‖ length(4 BE)`. The relay binds the
    /// chain to the HELLO-authenticated peer_id of this connection.
    /// Match `FRAME_TYPE_REGISTER_CHAIN` in `relay/src/main.rs`.
    private static let frameTypeRegisterChain: UInt8 = 12
    /// v2 chain-seed delivery (`FRAME_TYPE_CHAIN_SEED_DELIVERY` on the
    /// relay). Carries a sealed-sender envelope whose inner kind MUST
    /// be `chainSeedDelivery` (the recipient enforces this on the
    /// dispatch). A separate wire type from `frameTypeSend` because
    /// the first chain seed between a pair predates any delivery
    /// token (the chain it's delivering IS the first chain), so
    /// `check_delivery_token` on the relay side would reject a SEND
    /// here. Wire layout: `to_id(u16) ‖ from_id(u16) ‖ sealed`.
    private static let frameTypeChainSeedDelivery: UInt8 = 13
    /// DEREGISTER_CHAIN (client to relay) and CHAIN_NOTICE (relay to client); layouts in `RelayWire`.
    private static let frameTypeDeregisterChain: UInt8 = RelayWire.frameDeregisterChain
    private static let frameTypeChainNotice: UInt8 = RelayWire.frameChainNotice
    /// Body length of a COVER frame. Sized to roughly match the
    /// smallest padded sealed_ciphertext bucket so a passive
    /// observer can't trivially distinguish covers from short
    /// real SENDs at the cell-counting granularity.
    private static let coverPayloadLen: Int = 256
    /// Maximum gap between any two outgoing frames on a connected
    /// session before we emit a cover frame to fill the silence.
    /// 30 s balances battery / data overhead (~700 KB / day idle)
    /// against the timing-mask quality — short enough that an
    /// observer can't infer "the user is composing a message"
    /// from a multi-minute lull followed by a burst.
    private static let coverInterval: TimeInterval = 30
    private static let maxFrameBytes: UInt32 = 1024 * 1024
    /// Hard ceiling on the per-message TTL the sender can request; the
    /// relay clamps to this server-side too. 7 days.
    public static let maxTTLSeconds: UInt32 = 7 * 24 * 60 * 60

    /// How a relay is named in the system log.
    nonisolated private static func logName(_ host: String) -> String {
        #if DEBUG
        return "\(host.prefix(12))…"
        #else
        return "relay"
        #endif
    }

    public weak var delegate: RelayClientDelegate?
    /// The onion host this client was last asked to dial. Captured in
    /// `connect(to:port:)` so per-transition diagnostic log lines can
    /// identify which fleet member fired the event without the reader
    /// having to cross-reference timestamps against ChatStore's
    /// "connecting to Relay X" pre-dial line.
    private var lastTargetHost: String = ""
    /// Stable per-target bytes the app uses to scope v2 delivery-token
    /// chain IDs to one relay. A bearer token seen by one relay must
    /// not be usable at a sibling relay in the fanout.
    public private(set) var deliveryTokenNamespace = Data()
    public private(set) var state: State = .idle {
        didSet {
            guard oldValue != state else { return }
            let snapshot = state
            if snapshot != .connected { endBarriers() }
            // Diagnostic — every state transition. Without this, the
            // `.connected → .idle` flap that occasionally hits one
            // member of a multi-relay fleet (`pizziniN…` going dark
            // seconds after the relay-attest line) is invisible:
            // none of the four `.idle`-write sites in this file log
            // anything, so the only signal in the Console.app dump
            // is the perRelayState dict mutating in ChatStore, which
            // is too far downstream to tell us WHICH write fired.
            // The transition is public; which relay it was is only
            // named in a debug build (`logName`), so a release log
            // does not record who this phone talks to.
            let name = Self.logName(lastTargetHost)
            relayLog.info(
                "state: \(name, privacy: .public) \(String(describing: oldValue), privacy: .public) → \(String(describing: snapshot), privacy: .public)"
            )
            let delegate = self.delegate
            let client = self
            queue.async {
                delegate?.relayClient(client, didChange: snapshot)
            }
            // A version 4 HELLO that was never answered by a single frame and
            // then ended the connection: possibly a version 3 relay (7.13.10).
            if oldValue == .connected, wireVersion == 4, framesSinceHello == 0 {
                switch snapshot {
                case .idle, .failed:
                    queue.async { delegate?.relayClient(client, helloV4EndedWithoutAnyFrame: true) }
                default: break
                }
            }
            // Pacing pass: cover-traffic timer follows
            // connection state. Started when we transition into
            // `.connected`, torn down on any other state so the
            // timer can't fire against a dead socket.
            if state == .connected {
                startCoverTimer()
            } else {
                stopCoverTimer()
            }
            // End-to-end dial budget: the watchdog only guards the
            // in-flight `.connecting` / `.connectingToTor` phases.
            // Any terminal transition — reached `.connected`, gave up
            // with `.failed`, or socket `.idle` — means the dial is
            // over, so disarm it. `.connecting` / `.connectingToTor`
            // leave it running (the dial is still progressing).
            switch state {
            case .connected, .failed, .idle:
                cancelDialDeadline()
            case .connecting, .connectingToTor:
                break
            }
        }
    }

    /// Closure that signs an arbitrary payload with the local
    /// IdentityKey's private half. F-203: provided at construction time
    /// so RelayClient stays unaware of `Session` internals (cleaner test
    /// substitution + keeps `Sendable` inference simple). In production
    /// it's `{ try? session.identitySign($0) }`.
    public typealias HelloSigner = @Sendable (Data) -> Data?
    /// Signer that is told which HELLO tag to sign under (version 3 and
    /// version 4 use different tags, `RelayWire.helloTag(version:)`).
    public typealias TaggedHelloSigner = @Sendable (_ payload: Data, _ tag: Data) -> Data?

    private let queue = DispatchQueue(label: "app.pizzini.relay")
    private let myIdentity: Data
    private let myDeliveryTokenVerifyKey: Data
    private let signer: TaggedHelloSigner
    /// What a version 4 HELLO needs besides the identity signature: this device's public key, the
    /// newest device list and a signer with the device key (docs/PROTOCOL.md 7.13.2). Read each
    /// time a HELLO is sent, because the list changes.
    public struct DeviceHelloAuth: Sendable {
        public let devicePublic: Data
        public let list: Data
        public let sign: @Sendable (Data, Data) -> Data?
        public init(devicePublic: Data, list: Data, sign: @escaping @Sendable (Data, Data) -> Data?) {
            self.devicePublic = devicePublic; self.list = list; self.sign = sign
        }
    }
    /// Provider of `DeviceHelloAuth`; without one a version 4 HELLO cannot be sent.
    public var deviceAuth: (@Sendable () -> DeviceHelloAuth?)?
    /// What a version 5 HELLO needs besides the version 4 material (docs/PROTOCOL.md 7.14.5): the account's `Q_id`
    /// certificate and a signer with `Q_id`. `sign` receives the whole message (`u16_be(len(tag)) || tag || payload`) and signs
    /// it verbatim under the context `pizzini.pq.hello.v1`; in the app it is `{ store.pqSignRelayHello($0) }`.
    public struct PQHelloAuth: Sendable {
        public let certificate: Data
        public let sign: @Sendable (Data) -> Data?
        public init(certificate: Data, sign: @escaping @Sendable (Data) -> Data?) {
            self.certificate = certificate; self.sign = sign
        }
    }
    /// Provider of `PQHelloAuth`; without one (or without a channel) `helloVersion` 5 means 4.
    public var pqAuth: (@Sendable () -> PQHelloAuth?)?

    // ─── The post-quantum channel (docs/PROTOCOL.md 7.14) ──────────────
    /// Pinned channel keys of the relay of the current connection, newest first. NOT empty: every connection to this relay is a
    /// channel connection or no connection (no plaintext frame is ever written without a session).
    private var channelKeys: [Data] = []
    /// Index of the key the NEXT handshake uses; moves on after a failed handshake so a rotation window heals itself.
    private var channelKeyIndex = 0
    private var channelHandshake: RelayChannelHandshake?
    private var channelSession: RelayChannelSession?
    private var handshakeBuffer = Data()
    /// Serialises "seal, then enqueue the send" so records leave in the order of their counters.
    private let sendLock = NSLock()
    /// STATUS requests written to and answered on the current connection, and who waits for which answer.
    private let barrierLock = NSLock()
    private var statusAsked = 0
    private var statusAnswered = 0
    private var barriers: [(asked: Int, waiter: AsyncStream<Bool>.Continuation)] = []
    /// True while the current connection runs inside the channel (for tests and diagnostics).
    public var usesChannel: Bool {
        sendLock.lock()
        defer { sendLock.unlock() }
        return channelSession != nil
    }
    /// How long the one round trip handshake may take before the attempt is abandoned (the relay's own HELLO timeout is 30 s).
    public static let channelHandshakeTimeout: TimeInterval = 30
    /// This install's device id (1 = primary). Announced in a version 4 HELLO.
    public let deviceID: UInt8
    /// HELLO version the NEXT connection will use (3 or 4). The host sets it
    /// before `connect(to:port:)`; see `RelayWireDecision`. On a relay with pinned
    /// channel keys it is not consulted: the HELLO is 5 with a `Q_id`, else 4
    /// (docs/PROTOCOL.md 7.14.6). 5 is accepted and means "modern" (4 without channel).
    public var helloVersion: UInt8 = 3
    /// Version of the HELLO of the current connection (the layout of every
    /// addressed frame on it).
    public private(set) var wireVersion: UInt8 = 3
    /// Frames received since the current connection's HELLO was sent.
    private var framesSinceHello = 0
    private var connection: NWConnection?
    private var readBuffer = Data()
    /// Wall-clock of the last outgoing frame (real OR
    /// cover). The cover timer skips emission if a real frame
    /// has happened within `coverInterval` — active conversations
    /// produce no overhead.
    private var lastFrameSentAt = Date()
    /// Repeating timer driving cover emission. Lives on
    /// `queue` so all reads/writes against `lastFrameSentAt` and
    /// the connection happen on the same serial queue.
    private var coverTimer: DispatchSourceTimer?
    /// Latest APNs device token. Cached so we automatically re-register
    /// after a reconnect (the relay's push-token map is in-memory; a
    /// relay restart wipes it).
    private var pushToken: Data?

    /// SOCKS5 retry counter for the .onion path. The first SOCKS5
    /// CONNECT after a fresh install / fresh Tor bootstrap can fail
    /// because tor hasn't fetched the onion's introduction-point
    /// descriptor yet — HSDir lookup + rendezvous setup adds
    /// 10-30 s to the first dial against a new onion, often
    /// longer than the SOCKS reply tor returns when its first
    /// internal attempt times out. Subsequent attempts hit tor's
    /// descriptor cache and succeed in <1 s. Auto-retry up to
    /// `maxSocksRetries` times with `socksRetryDelay` backoff so
    /// the user doesn't see a spurious "Connection refused" on
    /// first launch. Reset to 0 on every new `connect()` call.
    private var socksRetries: Int = 0

    /// Bumped on every `disconnect()` (which `connect()` always calls
    /// first). A pending SOCKS retry scheduled via `queue.asyncAfter`
    /// captures this value and bails if it no longer matches — so a
    /// retry queued before a disconnect/background or a fresh connect
    /// can't resurrect a Tor dial against a torn-down/superseded
    /// connection (or defeat the dial-budget `.failed` terminal state).
    private var connectGeneration: Int = 0
    // `public` so pizziniTests/DialBudgetTests can pin the
    // dial-budget invariant. These are config knobs, not API
    // contract — the published value matters only as a backstop
    // relationship to `dialBudget` below.
    public static let maxSocksRetries: Int = 4
    public static let socksRetryDelay: TimeInterval = 5

    /// End-to-end wall-clock budget for a single `connect(to:)` →
    /// `.connected` transition on the .onion path. The per-phase
    /// deadlines (`TorController.bootstrapHardDeadline` 4 min,
    /// `hsFetchDeadline` 90 s, plus `maxSocksRetries × socksRetryDelay`
    /// = 20 s of SOCKS backoff) are sequential and additive — without
    /// a shared cap, a hostile network that slow-drips each phase can
    /// keep the user on a non-error "Connecting…" state for >5.5 min.
    /// This budget guarantees a single bounded, documented time to an
    /// actionable `.failed` state regardless of how the per-phase
    /// deadlines compose. It is sized as a BACKSTOP *above* the
    /// additive sum of the per-phase deadlines (bootstrap 240 s +
    /// HSFETCH 90 s + SOCKS retries ~20 s ≈ 350 s) so it only ever
    /// trips on a genuinely stuck dial — never on an honest-but-slow
    /// cold start — while still staying inside "the user thinks the
    /// app is broken".
    // `public` so pizziniTests/DialBudgetTests can pin the
    // dial-budget invariant.
    public static let dialBudget: TimeInterval = 7 * 60
    /// Watchdog enforcing `dialBudget`. Armed on the .onion path in
    /// `connect(to:)`, fires once if the dial hasn't reached
    /// `.connected` by the deadline, and is torn down on every
    /// terminal transition (`.connected` / `.failed` / `.idle`) and
    /// on `disconnect()`. Lives on `queue` like the cover timer so
    /// all state mutation stays on the one serial queue.
    private var dialDeadlineTimer: DispatchSourceTimer?

    /// Version 3 only: the signer signs under the version 3 tag.
    public init(
        myIdentity: Data,
        myDeliveryTokenVerifyKey: Data,
        signer: @escaping HelloSigner
    ) {
        self.myIdentity = myIdentity
        self.myDeliveryTokenVerifyKey = myDeliveryTokenVerifyKey
        self.signer = { payload, _ in signer(payload) }
        self.deviceID = 1
    }

    /// Linked-devices form: `deviceID` is announced in a version 4 HELLO and the
    /// signer receives the tag to sign under.
    public init(
        myIdentity: Data,
        myDeliveryTokenVerifyKey: Data,
        deviceID: UInt8,
        taggedSigner: @escaping TaggedHelloSigner
    ) {
        precondition(RelayWire.deviceRange.contains(deviceID), "device id out of range")
        self.myIdentity = myIdentity
        self.myDeliveryTokenVerifyKey = myDeliveryTokenVerifyKey
        self.signer = taggedSigner
        self.deviceID = deviceID
    }

    /// True when this connection can address `device` (version 4 relays
    /// only; a version 3 connection reaches device 1).
    public func canAddress(device: UInt8) -> Bool {
        device == 1 || (wireVersion == 4 && RelayWire.deviceRange.contains(device))
    }

    public func connect(to host: String, port: UInt16) {
        disconnect()
        pqRefusal = nil
        lastTargetHost = host
        deliveryTokenNamespace = Self.deliveryTokenNamespace(host: host, port: port)
        // A test run never dials a relay (production onions included); see `TestRunGuard`.
        if TestRunGuard.blocksNetwork {
            state = .failed(Self.blockedInTestRunText)
            return
        }
        state = .connecting
        socksRetries = 0
        guard let nwPort = NWEndpoint.Port(rawValue: port) else {
            state = .failed("Bad relay port (\(port))")
            return
        }
        // **D1 Tor-only enforcement.** The single chokepoint for the
        // production posture: any host that isn't a strictly-validated
        // v3 onion routes through `startTorConnection` below. A naive
        // `.hasSuffix(".onion")` gate is bypassable (Unicode look-alikes,
        // trailing whitespace, mixed case, `evil.com.onion`), so we use the
        // OnionHost canonicaliser: anything that isn't a canonical v3 onion
        // is rejected. There is no clearnet/direct-TCP path (F-TOR-01).
        if let canonical = OnionHost.canonical(host) {
            // The pinned post-quantum channel keys of this relay (none until its operator has deployed them).
            channelKeys = RelayChannelKeys.keys(forHost: canonical)
            // Arm the single end-to-end dial budget before the
            // multi-phase onion setup begins. Disarmed on the next
            // terminal transition (see `state` didSet) or
            // `disconnect()`.
            armDialDeadline()
            startTorConnection(host: canonical, port: nwPort)
            return
        }
        // F-TOR-01: transport is Tor-only. A non-canonical (non-onion) host
        // is rejected outright — there is no clearnet/direct-TCP fallback.
        state = .failed("This relay isn't a Tor address.")
    }

    public static let blockedInTestRunText = "Network is disabled in test runs."

    public static func deliveryTokenNamespace(host: String, port: UInt16) -> Data {
        var out = Data("pizzini.relay-target.v2".utf8)
        let canonicalHost = OnionHost.canonical(host) ?? host.lowercased()
        let hostBytes = Data(canonicalHost.utf8)
        var hostLengthBE = UInt32(hostBytes.count).bigEndian
        withUnsafeBytes(of: &hostLengthBE) { out.append(contentsOf: $0) }
        out.append(hostBytes)
        var portBE = port.bigEndian
        withUnsafeBytes(of: &portBE) { out.append(contentsOf: $0) }
        return out
    }

    /// .onion target. Multi-step setup:
    ///   1. Ensure embedded Tor is bootstrapped → get SOCKS port
    ///   2. Prime tor's HS-descriptor cache for `<host>` (see below)
    ///   3. Open NWConnection to the SOCKS endpoint (Unix socket with Arti)
    ///   4. SOCKS5 greeting + CONNECT to <host>:<port>
    ///   5. Drop into the relay HELLO + scheduleRead
    /// Any failure on the way maps to `state = .failed(...)` and the
    /// host's retry timer picks it up on the next tick.
    ///
    /// Step 2 is the difference between a working cold launch and the
    /// historic "first tap to Reconnect" symptom: tor's BOOTSTRAP=100
    /// event only proves the daemon can build *some* circuit, not that
    /// it knows how to reach this particular onion. Without an
    /// HSFETCH, the first SOCKS5 CONNECT is the one that triggers the
    /// HS-descriptor lookup, and tor returns `REP=0x01` or `0x06`
    /// before the lookup completes. See
    /// `TorController.prepareHiddenService(_:)` for the contract.
    private func startTorConnection(host: String, port: NWEndpoint.Port) {
        let target = host
        let targetPort = port.rawValue
        // Hold off on emitting `.connectingToTor(progress: 0)` until
        // we've checked whether Tor is already bootstrapped. The
        // common case after the first launch is "Tor is up", and
        // flashing 0% on every Reconnect tap is misleading. We make
        // the async hop on the Task below — `state` stays as
        // `.connecting` (set in the caller before this function
        // returned) in the meantime.
        Task { [weak self] in
            guard let self else { return }
            let dialStart = Date()
            let name = Self.logName(target)
            relayLog.info("dial: start host=\(name, privacy: .public):\(targetPort)")

            // Already bootstrapped? Skip the Tor UI phase entirely.
            // RelayClient's caller already moved state to .connecting;
            // we leave it there.
            let alreadyReady = await TorController.shared.isReady
            relayLog.debug("dial: TorController.isReady=\(alreadyReady)")
            let endpoint: TorSocksEndpoint
            if !alreadyReady {
                self.queue.async { [weak self] in
                    guard let self else { return }
                    // Seed the UI with the CURRENT bootstrap progress
                    // (which the poll task below will refresh every
                    // 200ms). On a cold launch this is 0; on a warm
                    // restart from cache it's typically already at
                    // 100 by the time we get here.
                    self.state = .connectingToTor(progress: 0)
                }
                // Sibling task: poll TorController.bootstrapProgress
                // and republish via `state`. Cheap (a MainActor hop
                // + int read every 200ms). Cancelled below once
                // bootstrap() returns.
                let progressTask = Task { [weak self] in
                    while !Task.isCancelled {
                        let pct = await TorController.shared.bootstrapProgress
                        self?.queue.async {
                            guard let self else { return }
                            if case .connectingToTor = self.state {
                                self.state = .connectingToTor(progress: pct)
                            }
                        }
                        try? await Task.sleep(nanoseconds: 200_000_000)
                    }
                }

                do {
                    endpoint = try await TorController.shared.bootstrap()
                    relayLog.info("dial: bootstrap done after \(Self.fmtElapsed(from: dialStart)) endpoint=\(endpoint)")
                } catch {
                    progressTask.cancel()
                    relayLog.error("dial: bootstrap threw after \(Self.fmtElapsed(from: dialStart)) — error=\(String(describing: error), privacy: .public)")
                    self.queue.async {
                        self.state = .failed("Couldn't start Tor: \(error)")
                    }
                    return
                }
                progressTask.cancel()
            } else {
                // Tor is already up. `bootstrap()` returns the cached
                // SOCKS port immediately; no progress emission needed.
                do {
                    endpoint = try await TorController.shared.bootstrap()
                    relayLog.debug("dial: bootstrap cached (sub-ms)")
                } catch {
                    relayLog.error("dial: cached-bootstrap unexpectedly threw — \(String(describing: error), privacy: .public)")
                    self.queue.async {
                        self.state = .failed("Couldn't start Tor: \(error)")
                    }
                    return
                }
            }

            // Step 2: warm tor's HS-descriptor cache for this onion
            // BEFORE the SOCKS5 CONNECT goes out. On cold launch
            // this is the load-bearing call — without it, the
            // SOCKS5 CONNECT races tor's directory machinery and
            // loses. On a warm reconnect (descriptor still cached
            // from a previous run) tor returns RECEIVED quickly
            // off its on-disk cache and we add ~1 s of latency to
            // the dial, which is below the user-perceptible
            // threshold. UI state stays at `.connecting` for this
            // phase — surfacing a separate "Fetching service…"
            // bucket is more accurate but noisier than the win is
            // worth.
            self.queue.async {
                self.state = .connecting
            }
            let prepStart = Date()
            do {
                try await TorController.shared.prepareHiddenService(target)
                relayLog.info("dial: prepareHiddenService done after \(Self.fmtElapsed(from: prepStart))")
            } catch {
                relayLog.error("dial: prepareHiddenService failed after \(Self.fmtElapsed(from: prepStart)) — \(String(describing: error), privacy: .public)")
                self.queue.async {
                    self.state = .failed("Couldn't find this relay through Tor: \(error)")
                }
                return
            }

            self.queue.async {
                relayLog.info("dial: opening SOCKS5 connection (total dial elapsed \(Self.fmtElapsed(from: dialStart)))")
                self.openSocksConnection(
                    endpoint: endpoint,
                    targetHost: target,
                    targetPort: targetPort
                )
            }
        }
    }

    /// Same `%.2fs` format as TorController's helper — kept private
    /// to this module so the RelayClient diagnostic lines round-trip
    /// timing data in the same shape `tor.lifecycle` does. Reader
    /// pasting an `app.pizzini.*` filter into Console.app sees one
    /// continuous timeline across the two subsystems.
    #if DEBUG
    /// TEST SEAM, compiled into Debug builds only: hand one received frame payload (type byte first) to the same
    /// reader a connection feeds, to check which delegate calls a frame causes without a relay.
    public func receiveFrameForTesting(_ payload: Data) { handleFrame(payload) }

    /// TEST SEAM, compiled into Debug builds only: delay the send-completion callback of every frame by this many
    /// seconds, to prove that a caller which must wait for the send really waits (a loopback send otherwise completes
    /// in microseconds, so waiting and not waiting look the same).
    public var sendCompletionHoldForTesting: TimeInterval = 0

    /// TEST SEAM, compiled into Debug builds only: connect to a relay on the
    /// loopback interface over plain TCP, without Tor, to exercise HELLO and
    /// the addressed frames against a locally started relay binary. Any host
    /// other than 127.0.0.1 is refused, so even a Debug build keeps the rule
    /// that no relay traffic leaves the device outside Tor (F-TOR-01).
    public func connectLoopbackForTesting(host: String = "127.0.0.1", port: UInt16, channelKeys: [Data] = []) {
        disconnect()
        guard host == "127.0.0.1", let nwPort = NWEndpoint.Port(rawValue: port) else {
            state = .failed("Loopback test seam only connects to 127.0.0.1.")
            return
        }
        self.channelKeys = channelKeys
        pqRefusal = nil
        lastTargetHost = host
        deliveryTokenNamespace = Self.deliveryTokenNamespace(host: host, port: port)
        state = .connecting
        let conn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: .tcp)
        self.connection = conn
        conn.stateUpdateHandler = { [weak self] s in
            guard let self else { return }
            switch s {
            case .ready:
                self.streamReady(trailing: Data())
            case .failed(let err):
                self.state = .failed(self.pqRefusal.map { Self.refusedStateText(reason: $0.reason) } ?? "loopback: \(err)")
            case .cancelled:
                self.state = .idle
            default:
                break
            }
        }
        conn.start(queue: queue)
    }
    #endif

    private static func fmtElapsed(from start: Date) -> String {
        String(format: "%.2fs", Date().timeIntervalSince(start))
    }

    private func openSocksConnection(
        endpoint: TorSocksEndpoint,
        targetHost: String,
        targetPort: UInt16
    ) {
        // Arti: a Unix domain socket in the app container. C tor
        // (fallback build): loopback TCP. See `TorSocksEndpoint`.
        guard let nwEndpoint = endpoint.nwEndpoint else {
            state = .failed("Bad Tor proxy endpoint (\(endpoint))")
            return
        }
        let conn = NWConnection(to: nwEndpoint, using: endpoint.nwParameters)
        self.connection = conn
        #if DEBUG
        relayLog.debug("socks: open → \(endpoint.description, privacy: .public)")
        #endif

        conn.stateUpdateHandler = { [weak self] s in
            guard let self else { return }
            switch s {
            case .ready:
                relayLog.debug("socks: TCP ready, starting SOCKS5 handshake")
                self.beginSocksHandshake(on: conn, endpoint: endpoint, targetHost: targetHost, targetPort: targetPort)
            case .waiting(let err):
                relayLog.debug("socks: TCP waiting (\(String(describing: err), privacy: .public))")
                self.state = .connecting
            case .failed(let err):
                relayLog.error("socks: TCP failed — \(String(describing: err), privacy: .public)")
                self.handleSocksFailure(
                    reason: "Tor proxy: \(err)",
                    endpoint: endpoint,
                    targetHost: targetHost,
                    targetPort: targetPort
                )
            case .cancelled:
                relayLog.info("nwconn → .cancelled — setting state=.idle on \(Self.logName(self.lastTargetHost), privacy: .public)")
                self.state = .idle
            default:
                break
            }
        }
        conn.start(queue: queue)
    }

    private func beginSocksHandshake(
        on conn: NWConnection,
        endpoint: TorSocksEndpoint,
        targetHost: String,
        targetPort: UInt16
    ) {
        // Stage 1: send the NO_AUTH greeting.
        conn.send(content: Socks5.clientGreeting, completion: .contentProcessed { [weak self] error in
            guard let self else { return }
            if let error {
                self.handleSocksFailure(
                    reason: "Tor proxy greeting send: \(error)",
                    endpoint: endpoint,
                    targetHost: targetHost,
                    targetPort: targetPort
                )
                return
            }
            self.readSocksGreetingReply(on: conn, endpoint: endpoint, targetHost: targetHost, targetPort: targetPort)
        })
    }

    private func readSocksGreetingReply(
        on conn: NWConnection,
        endpoint: TorSocksEndpoint,
        targetHost: String,
        targetPort: UInt16
    ) {
        // Greeting reply is exactly 2 bytes. Use minimum=maximum=2 so
        // NWConnection delivers in one chunk.
        conn.receive(minimumIncompleteLength: 2, maximumLength: 2) { [weak self] data, _, _, error in
            guard let self else { return }
            if let error {
                self.handleSocksFailure(
                    reason: "Tor proxy greeting reply: \(error)",
                    endpoint: endpoint,
                    targetHost: targetHost,
                    targetPort: targetPort
                )
                return
            }
            guard let data else {
                self.handleSocksFailure(
                    reason: "Tor proxy greeting reply: empty",
                    endpoint: endpoint,
                    targetHost: targetHost,
                    targetPort: targetPort
                )
                return
            }
            do {
                _ = try Socks5.parseGreetingReply(data)
            } catch {
                self.handleSocksFailure(
                    reason: "Tor proxy greeting reply: \(error)",
                    endpoint: endpoint,
                    targetHost: targetHost,
                    targetPort: targetPort
                )
                return
            }
            self.sendSocksConnect(on: conn, endpoint: endpoint, targetHost: targetHost, targetPort: targetPort)
        }
    }

    private func sendSocksConnect(
        on conn: NWConnection,
        endpoint: TorSocksEndpoint,
        targetHost: String,
        targetPort: UInt16
    ) {
        let req: Data
        do {
            req = try Socks5.connectRequest(host: targetHost, port: targetPort)
        } catch {
            // An over-length host can't be dialled — fail closed
            // rather than abort. OnionHost.canonical gates every host
            // into this path today, so this is a defence-in-depth
            // surface, not a reachable user flow.
            handleSocksFailure(
                reason: "Tor proxy connect: \(error)",
                endpoint: endpoint,
                targetHost: targetHost,
                targetPort: targetPort
            )
            return
        }
        conn.send(content: req, completion: .contentProcessed { [weak self] error in
            guard let self else { return }
            if let error {
                self.handleSocksFailure(
                    reason: "Tor proxy connect send: \(error)",
                    endpoint: endpoint,
                    targetHost: targetHost,
                    targetPort: targetPort
                )
                return
            }
            self.readSocksConnectReply(on: conn, endpoint: endpoint, targetHost: targetHost, targetPort: targetPort, buffer: Data())
        })
    }

    private func readSocksConnectReply(
        on conn: NWConnection,
        endpoint: TorSocksEndpoint,
        targetHost: String,
        targetPort: UInt16,
        buffer: Data
    ) {
        // CONNECT reply is variable length (10-262 bytes). We can't
        // ask NWConnection for "exactly enough" because we don't know
        // the length until we've parsed past the ATYP byte. Read up to
        // 262 bytes (the absolute maximum) and let the parser tell us
        // when it has a complete frame.
        conn.receive(minimumIncompleteLength: 1, maximumLength: 262) { [weak self] data, _, _, error in
            guard let self else { return }
            if let error {
                self.handleSocksFailure(
                    reason: "Tor proxy connect reply: \(error)",
                    endpoint: endpoint,
                    targetHost: targetHost,
                    targetPort: targetPort
                )
                return
            }
            var buf = buffer
            if let data, !data.isEmpty {
                buf.append(data)
            }
            do {
                switch try Socks5.tryParseConnectReply(buf) {
                case .complete(let consumed):
                    // Anything past `consumed` belongs to the relay
                    // stream (the relay's HELLO is client-initiated,
                    // so the proxy shouldn't have any post-reply bytes
                    // yet — but seed the relay buffer defensively).
                    let trailing = buf.dropFirst(consumed)
                    relayLog.info("socks: REP=0x00 success — \(self.channelKeys.isEmpty ? "sending HELLO" : "starting the secure channel", privacy: .public)")
                    self.streamReady(trailing: Data(trailing))
                case .incomplete:
                    self.readSocksConnectReply(on: conn, endpoint: endpoint, targetHost: targetHost, targetPort: targetPort, buffer: buf)
                }
            } catch {
                self.handleSocksFailure(
                    reason: "Tor proxy connect reply: \(error)",
                    endpoint: endpoint,
                    targetHost: targetHost,
                    targetPort: targetPort
                )
            }
        }
    }

    /// Centralised failure-handling for the .onion SOCKS5 path.
    /// First-time dials against a brand-new onion routinely fail
    /// because tor hasn't yet fetched the hidden-service descriptor
    /// — HSDir lookup + rendezvous setup is 10-30 s on the cold path
    /// while tor's internal timeout for the SOCKS5 request is much
    /// shorter, so tor returns a non-zero REP byte (or the kernel
    /// returns ECONNREFUSED if the SOCKS connection gets torn down)
    /// before the descriptor cache is warm. Auto-retry with a fixed
    /// 5 s back-off up to `maxSocksRetries` times — by then tor has
    /// the descriptor cached and the subsequent SOCKS5 dial
    /// succeeds in well under a second.
    ///
    /// Must run on `queue` (every call-site already does).
    private func handleSocksFailure(
        reason: String,
        endpoint: TorSocksEndpoint,
        targetHost: String,
        targetPort: UInt16
    ) {
        // A reset right after a refusal notice is the refusal, not a Tor fault: no SOCKS retry (the pin only lapses with time).
        if let refusal = pqRefusal {
            if let conn = connection {
                conn.stateUpdateHandler = nil
                conn.cancel()
            }
            connection = nil
            state = .failed(Self.refusedStateText(reason: refusal.reason))
            return
        }
        // Cancel the dead SOCKS connection so its stateUpdateHandler
        // doesn't fire `.failed` AGAIN from inside a retry attempt,
        // AND clear the handler first so the in-flight `.cancelled`
        // callback that NWConnection.cancel() will deliver cannot
        // stamp `state = .idle` over the `.connecting` we set below.
        // NWConnection retains the handler closure; nilling it
        // detaches the callback path before we trigger the
        // cancellation that would otherwise enqueue a final
        // `.cancelled` event on `queue`.
        if let conn = connection {
            conn.stateUpdateHandler = nil
            conn.cancel()
        }
        connection = nil

        if socksRetries < Self.maxSocksRetries {
            socksRetries += 1
            // Stay in `.connecting` rather than flapping to `.failed`
            // and back — the UI shouldn't show an error during what
            // is effectively a single ongoing connection attempt.
            state = .connecting
            let attempt = socksRetries
            relayLog.info("socks: retry \(attempt)/\(Self.maxSocksRetries) in \(Int(Self.socksRetryDelay))s — \(reason, privacy: .public)")
            let gen = connectGeneration
            queue.asyncAfter(deadline: .now() + Self.socksRetryDelay) { [weak self] in
                // Bail if a disconnect/background or a fresh connect
                // happened while we waited — the captured generation no
                // longer matches, so this dial is stale.
                guard let self, self.connectGeneration == gen else { return }
                self.openSocksConnection(
                    endpoint: endpoint,
                    targetHost: targetHost,
                    targetPort: targetPort
                )
            }
            return
        }
        // Out of retries — surface the last failure to the host so the
        // user-facing retry timer / Reconnect button can pick it up.
        relayLog.error("socks: out of retries — surfacing .failed with reason=\(reason, privacy: .public)")
        state = .failed(reason)
    }

    public func disconnect() {
        // Detach the stateUpdateHandler before cancellation. Without
        // this, NWConnection.cancel() enqueues a `.cancelled` state
        // update on `queue`; that callback would run AFTER a
        // subsequent `connect()` set `state = .connecting`, and the
        // handler's `case .cancelled: state = .idle` line would
        // stamp `.idle` over the freshly-started connection's
        // `.connecting`. Clearing the handler first severs the
        // notification path so we don't mutate stale state.
        if let conn = connection {
            conn.stateUpdateHandler = nil
            conn.cancel()
        }
        connection = nil
        endBarriers()
        readBuffer.removeAll()
        tearDownChannel()
        // Invalidate any SOCKS retry still queued via `queue.asyncAfter`.
        // Without this it fires after a disconnect/background and
        // resurrects a Tor dial the host explicitly tore down.
        connectGeneration += 1
        // Drop the dial-budget watchdog — there's no dial in flight
        // after a disconnect. `connect()` re-arms it for the next
        // onion dial.
        cancelDialDeadline()
    }

    /// SEND v2 — sealed envelope, sender-chosen TTL (clamped to 7 days
    /// by the relay), optional Phase-3 token. `from_id` no longer rides
    /// at the wire level; it's inside the cert in the sealed envelope.
    public func sendSealed(
        toPeer to: Data,
        toDevice: UInt8 = 1,
        sealedCiphertext: Data,
        ttlSeconds: UInt32,
        token: Data = Data()
    ) {
        writeRoutedSealed(
            frameType: Self.frameTypeSend,
            toDevice: toDevice,
            toPeer: to,
            sealedCiphertext: sealedCiphertext,
            ttlSeconds: ttlSeconds,
            token: token,
        )
    }

    /// ACK frame — same shape as SEND v2. The sealed envelope's inner
    /// plaintext should be `RelayClient.ackMarker || message_id`.
    public func sendAck(
        toPeer to: Data,
        toDevice: UInt8 = 1,
        sealedCiphertext: Data,
        ttlSeconds: UInt32,
        token: Data = Data()
    ) {
        writeRoutedSealed(
            frameType: Self.frameTypeAck,
            toDevice: toDevice,
            toPeer: to,
            sealedCiphertext: sealedCiphertext,
            ttlSeconds: ttlSeconds,
            token: token,
        )
    }

    private func writeRoutedSealed(
        frameType: UInt8,
        toDevice: UInt8,
        toPeer to: Data,
        sealedCiphertext: Data,
        ttlSeconds: UInt32,
        token: Data,
    ) {
        guard let connection, state == .connected, canAddress(device: toDevice) else { return }
        let ttl = min(ttlSeconds, Self.maxTTLSeconds)
        let payload = RelayWire.routed(
            frameType: frameType, version: wireVersion, to: to, toDevice: toDevice,
            ttl: ttl, token: token, sealed: sealedCiphertext,
        )
        writeFrame(payload, on: connection)
    }

    public func requestBundle(fromPeer to: Data, toDevice: UInt8 = 1, hashcashNonce: UInt64) {
        guard let connection, state == .connected, canAddress(device: toDevice) else { return }
        let payload = RelayWire.bundleRequest(
            version: wireVersion, to: to, toDevice: toDevice,
            from: myIdentity, fromDevice: deviceID, hashcashNonce: hashcashNonce,
        )
        writeFrame(payload, on: connection)
    }

    public func sendBundle(toPeer to: Data, toDevice: UInt8 = 1, bundle: Data) {
        guard let connection, state == .connected, canAddress(device: toDevice) else { return }
        let payload = RelayWire.fromAddressed(
            frameType: RelayWire.frameBundleResponse, version: wireVersion, to: to, toDevice: toDevice,
            from: myIdentity, fromDevice: deviceID, rest: bundle,
        )
        writeFrame(payload, on: connection)
    }

    /// Ship a chain-seed-delivery sealed envelope over its dedicated
    /// wire frame (type 13). The relay forwards to `to` without the
    /// SEND-frame's delivery-token gate (because the first seed
    /// between a pair predates any chain on the wire), but enforces
    /// a per-(from, to) rate limit instead. The recipient verifies
    /// the sealed inner kind is `chainSeedDelivery` and that the
    /// sender is in their contacts before installing the chain.
    public func sendChainSeedFrame(toPeer to: Data, toDevice: UInt8 = 1, sealedCiphertext: Data) {
        guard let connection, state == .connected, canAddress(device: toDevice) else { return }
        let payload = RelayWire.fromAddressed(
            frameType: RelayWire.frameChainSeedDelivery, version: wireVersion, to: to, toDevice: toDevice,
            from: myIdentity, fromDevice: deviceID, rest: sealedCiphertext,
        )
        writeFrame(payload, on: connection)
    }

    /// REGISTER_CHAIN: tell the relay about a hash-chain root we just
    /// minted. The relay binds this chain to our HELLO-authenticated
    /// peer_id, then validates future v2 SENDs to us against the
    /// matching `(chain_id, root)`. Body layout matches the relay's
    /// `parse_register_chain`:
    ///   `chain_id(16) ‖ root(32) ‖ length(4 BE)` plus the step
    ///   version byte for version 1 chains.
    /// Frame type 12, paralleling `frameTypeRegisterPush`.
    public func sendRegisterChain(chainID: Data, root: Data, length: UInt32, version: UInt8 = 0) {
        precondition(chainID.count == 16, "chainID must be 16 bytes")
        precondition(root.count == 32, "root must be 32 bytes")
        guard let connection, state == .connected else { return }
        writeFrame(RelayWire.registerChain(chainID: chainID, root: root, length: length, version: version), on: connection)
    }

    /// DEREGISTER_CHAIN: withdraw a chain registered with `sendRegisterChain`. `chainID` is the relay-scoped id that
    /// was registered. No answer; an unknown id is ignored, so the frame can be repeated on every connection.
    public func sendDeregisterChain(chainID: Data, mode: RelayWire.DeregisterChainMode) {
        precondition(chainID.count == 16, "chainID must be 16 bytes")
        guard let connection, state == .connected else { return }
        writeFrame(RelayWire.deregisterChain(chainID: chainID, mode: mode), on: connection)
    }

    /// Ask the relay which build it is running. The relay
    /// replies asynchronously via `didReceiveStatus`. The query is
    /// idempotent — issuing it on every reconnect is the recommended
    /// pattern (the Settings panel reads the latest snapshot).
    public func requestStatus() {
        sendStatusRequest(waiter: nil)
    }

    /// Asks for STATUS behind everything already handed to this connection. The relay handles the frames of a connection
    /// in order, so its answer shows that it has handled what was sent before. The stream yields one value and ends: true
    /// for that answer, false when the connection ends first or `limit` seconds pass.
    public func beginBarrier(limit: TimeInterval) -> AsyncStream<Bool> {
        let (stream, waiter) = AsyncStream.makeStream(of: Bool.self)
        sendStatusRequest(waiter: waiter)
        queue.asyncAfter(deadline: .now() + limit) {
            waiter.yield(false)
            waiter.finish()
        }
        return stream
    }

    /// Every STATUS request is counted, so an answer to an earlier one never counts for a later barrier.
    private func sendStatusRequest(waiter: AsyncStream<Bool>.Continuation?) {
        barrierLock.lock()
        defer { barrierLock.unlock() }
        // Empty body — frame-type byte is the entire payload. The
        // relay tolerates trailing bytes for forward compatibility;
        // we don't send any so an older relay implementation can't
        // be fed a length-prefix that desynchronises its parser.
        guard let connection, state == .connected, writeFrame(RelayWire.statusRequest(), on: connection) else {
            waiter?.yield(false)
            waiter?.finish()
            return
        }
        statusAsked += 1
        if let waiter { barriers.append((statusAsked, waiter)) }
    }

    private func noteStatusAnswer() {
        barrierLock.lock()
        defer { barrierLock.unlock() }
        statusAnswered += 1
        for barrier in barriers where barrier.asked <= statusAnswered {
            barrier.waiter.yield(true)
            barrier.waiter.finish()
        }
        barriers.removeAll { $0.asked <= statusAnswered }
    }

    /// The counts belong to one connection.
    private func endBarriers() {
        barrierLock.lock()
        defer { barrierLock.unlock() }
        for barrier in barriers {
            barrier.waiter.yield(false)
            barrier.waiter.finish()
        }
        barriers.removeAll()
        statusAsked = 0
        statusAnswered = 0
    }

    /// Publishes our APNs device token so the relay can wake us when a
    /// SEND lands while we're disconnected. Token is cached and
    /// re-sent automatically after a reconnect.
    public func registerPush(token: Data) {
        pushToken = token
        let st = state
        relayLog.info("registerPush called on \(Self.logName(self.lastTargetHost), privacy: .public) (state=\(String(describing: st), privacy: .public), token=\(token.count) bytes)")
        if state == .connected {
            sendRegisterPush(token: token)
        }
    }

    /// Release this relay's claim on our APNs token. Sent by the
    /// host when a different relay is elected push-primary so the
    /// previous primary's persistent push-token store drops the
    /// entry. Without DEREGISTER, after every reshuffle every
    /// historical primary keeps emitting duplicate APNs wake-ups
    /// for every inbound SEND until the relay-side TTL purge
    /// (30 days). Idempotent both client- and server-side; safe
    /// to send even if we never registered. No-op if not connected
    /// — the relay has no record either way once the socket dropped.
    public func deregisterPush() {
        _ = sendDeregisterPush(onSent: nil)
    }

    /// `deregisterPush()` for the emergency wipe: returns once the connection reports the frame as handed to the network
    /// stack, or after `timeout` seconds, whichever comes first. Without the wait the caller's next step (disconnecting)
    /// cancels the socket before the frame leaves. `true` means the frame was sent; `false` means nothing was sent (offline,
    /// no channel session, send error) or the wait ran out. Never throws and never blocks past `timeout`.
    public func deregisterPushAndWait(timeout: TimeInterval = 1.0) async -> Bool {
        await withCheckedContinuation { continuation in
            let once = SendOutcomeGate(continuation)
            guard sendDeregisterPush(onSent: { once.finish($0) }) else {
                once.finish(false)
                return
            }
            queue.asyncAfter(deadline: .now() + max(0, timeout)) { once.finish(false) }
        }
    }

    /// Clears the cached token and, when connected, writes DEREGISTER_PUSH. Returns whether a frame was handed to the
    /// writer; `onSent` then reports the outcome of the send.
    private func sendDeregisterPush(onSent: (@Sendable (Bool) -> Void)?) -> Bool {
        let hadToken = pushToken != nil
        pushToken = nil
        guard state == .connected, let connection else {
            // `electPushPrimary` calls this on every non-primary relay
            // on every state transition, so the not-connected /
            // nothing-cached case is overwhelmingly the common one —
            // stay silent to keep the log readable. Only the rare case
            // where a cached token was actually dropped while offline
            // is worth a line.
            if hadToken {
                relayLog.info(
                    "deregisterPush: cleared cached token on \(Self.logName(self.lastTargetHost), privacy: .public) (offline — no frame sent)"
                )
            }
            return false
        }
        relayLog.info(
            "deregisterPush → \(Self.logName(self.lastTargetHost), privacy: .public) (connected — sending DEREGISTER_PUSH)"
        )
        return writeFrame(RelayWire.deregisterPush(), on: connection, onSent: onSent)
    }

    private func sendRegisterPush(token: Data) {
        guard let connection else { return }
        writeFrame(RelayWire.registerPush(token: token), on: connection)
    }

    /// Returns false when no HELLO went out (the state is then `.failed`).
    private func sendHello() -> Bool {
        guard let connection else { return false }
        // F-203: build the possession-proof payload and sign with the
        // IdentityKey private half before assembling the wire frame.
        let timestampSecs = UInt64(Date().timeIntervalSince1970)
        guard let nonce = try? randomBytes(Self.helloNonceLen) else { return false }
        // The `signer` closure now signs via the domain-
        // separated v2 FFI, which prepends `u16_be(tag_len) || tag`
        // to the payload internally. The relay's verify reconstructs
        // the same bytes via `build_hello_signing_payload`.
        //
        // Version 5 (docs/PROTOCOL.md 7.14.5) exists only inside the post-quantum channel and only for an account that has a
        // `Q_id`. A relay with pinned channel keys speaks version 4 and 5 by construction, so `helloVersion` (a statement about
        // relays that may predate version 4) is not consulted for it: 5 with a `Q_id`, else 4 (a relay that pinned this
        // peer's `Q_id` then refuses it, which is the downgrade protection working, not a bug).
        let inChannel = channelSession != nil
        let pqAuthNow: PQHelloAuth? = inChannel ? pqAuth?() : nil
        let version: UInt8
        if let p = pqAuthNow, p.certificate.count == RelayWire.qCertificateLength, RelayWire.deviceRange.contains(deviceID) {
            version = 5
        } else if (helloVersion >= 4 || inChannel) && RelayWire.deviceRange.contains(deviceID) {
            version = 4
        } else {
            version = 3
        }
        // Version 3 reaches device 1 only; a device other than 1 never speaks it.
        guard version >= 4 || deviceID == 1 else {
            state = .failed("This relay is too old for linked devices.")
            return false
        }
        var auth: DeviceHelloAuth?
        if version >= 4 {
            auth = deviceAuth?()
            guard let a = auth, a.devicePublic.count == 33, a.list.count <= RelayWire.maxDeviceListBytes else {
                state = .failed("Couldn't sign in to this relay (device key unavailable).")
                return false
            }
        }
        var qFingerprint = Data()
        if version == 5 {
            guard let p = pqAuthNow, let f = RelayWire.certificateFingerprint(p.certificate) else {
                state = .failed("Couldn't sign in to this relay (post-quantum identity unavailable).")
                return false
            }
            qFingerprint = f
        }
        let signingPayload: Data
        if version == 5, let binding = channelSession?.binding {
            signingPayload = RelayWire.helloV5SigningPayload(
                peerID: myIdentity, verifyKey: myDeliveryTokenVerifyKey, timestamp: timestampSecs, nonce: nonce, deviceID: deviceID,
                devicePublic: auth?.devicePublic ?? Data(), list: auth?.list ?? Data(), binding: binding, fingerprint: qFingerprint)
        } else {
            signingPayload = RelayWire.helloSigningPayload(
                version: version, peerID: myIdentity, verifyKey: myDeliveryTokenVerifyKey,
                timestamp: timestampSecs, nonce: nonce, deviceID: deviceID,
                devicePublic: auth?.devicePublic ?? Data(), list: auth?.list ?? Data(),
            )
        }
        var deviceSignature = Data()
        if let a = auth {
            guard let ds = a.sign(signingPayload, RelayWire.helloTag(version: version)), ds.count == 64 else {
                state = .failed("Couldn't sign in to this relay (device key unavailable).")
                return false
            }
            deviceSignature = ds
        }
        guard let signature = signer(signingPayload, RelayWire.helloTag(version: version)), signature.count == 64 else {
            // Without a valid signature the relay will drop the HELLO,
            // and a half-open TCP connection is worse than a clean
            // failure. Mark .failed so the UI surfaces the error.
            state = .failed("Couldn't sign in to this relay (identity key unavailable).")
            return false
        }
        var qSignature = Data()
        if version == 5, let p = pqAuthNow {
            let message = RelayWire.taggedMessage(tag: RelayWire.helloTag(version: 5), payload: signingPayload)
            guard let qs = p.sign(message), qs.count == RelayWire.qSignatureLength else {
                state = .failed("Couldn't sign in to this relay (post-quantum identity unavailable).")
                return false
            }
            qSignature = qs
        }

        // A version 5 connection addresses its frames like version 4.
        wireVersion = min(version, 4)
        framesSinceHello = 0
        let payload = RelayWire.hello(
            version: version, peerID: myIdentity, verifyKey: myDeliveryTokenVerifyKey,
            timestamp: timestampSecs, nonce: nonce, deviceID: deviceID, signature: signature,
            devicePublic: auth?.devicePublic ?? Data(), list: auth?.list ?? Data(), deviceSignature: deviceSignature,
            qCertificate: pqAuthNow?.certificate ?? Data(), qSignature: qSignature,
        )
        writeFrame(payload, on: connection)
        return true
    }

    // ─── The post-quantum channel (docs/PROTOCOL.md 7.14) ──────────────

    /// The stream to the relay is up (after the SOCKS reply, or on loopback). Without pinned keys this is the plain protocol
    /// exactly as before; with keys it is the handshake first and the HELLO only inside the channel.
    private func streamReady(trailing: Data) {
        guard connection != nil else { return }
        tearDownChannel()
        if channelKeys.isEmpty {
            if !trailing.isEmpty { readBuffer.append(trailing) }
            guard sendHello() else { return }
            if let token = pushToken { sendRegisterPush(token: token) }
            state = .connected
            scheduleRead()
            return
        }
        let key = channelKeys[channelKeyIndex % channelKeys.count]
        guard let hs = RelayChannelHandshake(pinnedKey: key) else {
            // A pinned key that does not validate is a bug in the app's list, never a reason to speak plainly.
            state = .failed("Secure channel to this relay failed (the pinned key is invalid).")
            return
        }
        channelHandshake = hs
        handshakeBuffer = trailing
        lastFrameSentAt = Date()
        // msg1 goes out unframed and unsealed: it IS the handshake. No other byte is written before the session exists.
        connection?.send(content: hs.msg1, completion: .contentProcessed { [weak self] error in
            if let error {
                relayLog.error("channel: msg1 send error — \(String(describing: error), privacy: .public)")
                self?.state = .failed("\(error)")
            }
        })
        let gen = connectGeneration
        queue.asyncAfter(deadline: .now() + Self.channelHandshakeTimeout) { [weak self] in
            guard let self, self.connectGeneration == gen, self.channelHandshake != nil else { return }
            self.failChannel("Secure channel to this relay timed out.")
        }
        scheduleRead()
    }

    /// Bytes from the socket, in the stage the connection is in: handshake reply, channel records, or (no pinned key) frames.
    private func ingest(_ data: Data) {
        if let session = channelSession {
            guard let plain = session.open(data) else {
                failChannel("This relay sent data that does not authenticate.")
                return
            }
            readBuffer.append(plain)
            drainFrames()
            return
        }
        if let hs = channelHandshake {
            handshakeBuffer.append(data)
            guard handshakeBuffer.count >= RelayChannelHandshake.msg2Length else { return }
            let msg2 = handshakeBuffer.prefix(RelayChannelHandshake.msg2Length)
            let rest = Data(handshakeBuffer.dropFirst(RelayChannelHandshake.msg2Length))
            handshakeBuffer.removeAll()
            channelHandshake = nil
            guard let session = hs.finish(msg2: Data(msg2)) else {
                failChannel("Secure channel to this relay failed: it did not prove the pinned keys.")
                return
            }
            sendLock.lock()
            channelSession = session
            sendLock.unlock()
            relayLog.info("channel: established — sending HELLO inside it")
            guard sendHello() else { return }
            if let token = pushToken { sendRegisterPush(token: token) }
            state = .connected
            if !rest.isEmpty { ingest(rest) }
            return
        }
        readBuffer.append(data)
        drainFrames()
    }

    /// A channel that could not be set up or broke: final for this connection, never retried in the clear. The next attempt
    /// uses the next pinned key if there is one (a rotation in progress).
    private func failChannel(_ reason: String) {
        relayLog.error("channel: \(reason, privacy: .public)")
        channelKeyIndex += 1
        if let conn = connection {
            conn.stateUpdateHandler = nil
            conn.cancel()
        }
        connection = nil
        tearDownChannel()
        readBuffer.removeAll()
        state = .failed(reason)
    }

    private func tearDownChannel() {
        sendLock.lock()
        channelSession?.close()
        channelSession = nil
        sendLock.unlock()
        channelHandshake = nil
        handshakeBuffer.removeAll()
    }

    @discardableResult
    private func writeFrame(_ payload: Data, on connection: NWConnection, onSent: (@Sendable (Bool) -> Void)? = nil) -> Bool {
        var wire = RelayWire.framed(payload)
        // Every outgoing frame — real or cover — pushes
        // `lastFrameSentAt` forward so the cover timer skips
        // emission for at least `coverInterval` afterwards.
        lastFrameSentAt = Date()
        // Sealing and enqueueing happen under one lock so the records leave in the order of their counters. With a pinned
        // key nothing is ever written without a session: a plaintext frame on a relay we hold keys for would be a downgrade.
        sendLock.lock()
        defer { sendLock.unlock() }
        if !channelKeys.isEmpty {
            guard let session = channelSession, let sealed = session.seal(wire) else { return false }
            wire = sealed
        }
        let frame = wire
        connection.send(content: frame, completion: .contentProcessed { [weak self] error in
            if let error {
                let name = Self.logName(self?.lastTargetHost ?? "")
                relayLog.error("writeFrame send error on \(name, privacy: .public): \(String(describing: error), privacy: .public)")
                self?.state = .failed("\(error)")
            }
            guard let onSent else { return }
            let succeeded = error == nil
            #if DEBUG
            if let hold = self?.sendCompletionHoldForTesting, hold > 0 {
                self?.queue.asyncAfter(deadline: .now() + hold) { onSent(succeeded) }
                return
            }
            #endif
            onSent(succeeded)
        })
        return true
    }

    // ─── Cover-traffic pacing ─────────────────────────────────

    private func startCoverTimer() {
        // Idempotent re-arm. Reconnect → state cycles through
        // .connecting → .connected; the second entry must not stack
        // a duplicate timer.
        stopCoverTimer()
        let timer = DispatchSource.makeTimerSource(queue: queue)
        // Half-interval cadence so a real send that lands just
        // before the next deadline doesn't push the next cover by
        // an extra full interval. With check-and-skip semantics,
        // this gives an effective worst-case gap of
        // `coverInterval + coverInterval/2` between any two
        // outgoing frames — close enough to "uniform" for the
        // timing-mask purpose.
        let cadence = max(1, Int(Self.coverInterval / 2))
        timer.schedule(
            deadline: .now() + .seconds(cadence),
            repeating: .seconds(cadence),
        )
        timer.setEventHandler { [weak self] in
            self?.maybeSendCover()
        }
        timer.resume()
        coverTimer = timer
    }

    private func stopCoverTimer() {
        coverTimer?.cancel()
        coverTimer = nil
    }

    /// Called on the cover-timer cadence. Emits a COVER frame only
    /// when the channel has been silent for at least
    /// `coverInterval`, so an active conversation produces zero
    /// cover-traffic overhead.
    private func maybeSendCover() {
        guard state == .connected, let connection else { return }
        let elapsed = Date().timeIntervalSince(lastFrameSentAt)
        guard elapsed >= Self.coverInterval else { return }
        // No random body, no cover frame this time.
        guard let random = try? randomBytes(Self.coverPayloadLen) else { return }
        writeFrame(RelayWire.cover(body: random), on: connection)
    }

    // ─── End-to-end dial budget ───────────────────────────────────────

    /// Arm the single wall-clock watchdog for the whole onion dial.
    /// Idempotent — a fresh `connect()` cancels any prior timer
    /// first. When it fires, the dial has spent the full `dialBudget`
    /// across bootstrap + HSFETCH + SOCKS retries without reaching
    /// `.connected`; surface `.failed` with a network-diagnostic
    /// reason so the host's retry timer / Reconnect button picks it
    /// up and the user gets an actionable state instead of an
    /// indefinite "Connecting…".
    private func armDialDeadline() {
        cancelDialDeadline()
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + Self.dialBudget)
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            // Only the in-flight phases are still the watchdog's
            // concern; a terminal state would already have cancelled
            // this timer, but re-check defensively.
            switch self.state {
            case .connecting, .connectingToTor:
                relayLog.error("dial: end-to-end budget of \(Int(Self.dialBudget))s exceeded — surfacing .failed")
                // Tear down whatever connection / retry is in flight
                // so a late SOCKS callback can't flip us back off
                // `.failed`.
                if let conn = self.connection {
                    conn.stateUpdateHandler = nil
                    conn.cancel()
                }
                self.connection = nil
                // Invalidate any SOCKS retry already queued by
                // `handleSocksFailure` via `queue.asyncAfter`. Cancelling
                // the connection does NOT cancel that block: it captured
                // the generation and would still match, fire up to
                // `socksRetryDelay` later, and re-dial a client the budget
                // just moved to `.failed` — flipping the UI back off its
                // terminal state. `disconnect()` bumps for the same
                // reason; this is the other terminal transition.
                self.connectGeneration += 1
                self.state = .failed("Couldn't reach this relay within \(Int(Self.dialBudget))s — network might be blocking Tor.")
            case .connected, .failed, .idle:
                break
            }
        }
        timer.resume()
        dialDeadlineTimer = timer
    }

    /// Disarm the dial-budget watchdog. Called on every terminal
    /// state transition and from `disconnect()`. Idempotent.
    private func cancelDialDeadline() {
        dialDeadlineTimer?.cancel()
        dialDeadlineTimer = nil
    }

    private func scheduleRead() {
        connection?.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            if let error {
                // A reset right after a refusal notice is the refusal, not a network fault.
                self.state = .failed(self.pqRefusal.map { Self.refusedStateText(reason: $0.reason) } ?? "\(error)")
                return
            }
            if let data, !data.isEmpty {
                self.ingest(data)
            }
            if isComplete {
                // The relay closed before the handshake finished (it does not hold the key we pinned, or it predates the
                // channel): a failure, never a reason to speak plainly. The next attempt tries the next pinned key, if any.
                if self.channelHandshake != nil {
                    self.failChannel("Secure channel to this relay failed: the relay closed the connection.")
                    return
                }
                // Closed right after a refusal notice: a failure with its own text, so the host retries slowly and explains.
                if let refusal = self.pqRefusal {
                    self.state = .failed(Self.refusedStateText(reason: refusal.reason))
                    return
                }
                relayLog.info("receive isComplete=true — peer sent FIN — setting state=.idle on \(Self.logName(self.lastTargetHost), privacy: .public) (buffer=\(self.readBuffer.count) bytes pending)")
                self.state = .idle
                return
            }
            self.scheduleRead()
        }
    }

    private func drainFrames() {
        while readBuffer.count >= 4 {
            let lenBytes = readBuffer.prefix(4)
            // loadUnaligned: Data slices may not honour 4-byte alignment.
            let len = lenBytes.withUnsafeBytes { ptr -> UInt32 in
                let raw = ptr.loadUnaligned(as: UInt32.self)
                return UInt32(bigEndian: raw)
            }
            if len > Self.maxFrameBytes {
                state = .failed("This relay sent a frame larger than Pizzini accepts (\(len) bytes).")
                return
            }
            let total = 4 + Int(len)
            if readBuffer.count < total { return }
            let payload = readBuffer.subdata(in: 4..<total)
            readBuffer.removeSubrange(0..<total)
            handleFrame(payload)
        }
    }

    private func handleFrame(_ payload: Data) {
        guard let type = payload.first else { return }
        framesSinceHello += 1
        // Version 4 connections receive the addressed frames in the version 4
        // layout (7.13.3); everything else is identical in both versions.
        if wireVersion == 4, handleV4Addressed(type: type, body: Data(payload.dropFirst())) { return }
        var cursor = Cursor(payload.dropFirst())
        let delegate = self.delegate
        let client = self
        switch type {
        case Self.frameTypeRefused:
            var c = cursor
            guard let reason = c.u8(), let days = c.u8() else { return }
            pqRefusal = (reason, days)
            DispatchQueue.main.async { delegate?.relayClient(client, pqIdentityRefused: reason, daysUntilLapse: days) }
        case Self.frameTypeSend, Self.frameTypeAck:
            // SEND v2 / ACK: u16 to + u32 ttl + u16 token + sealed.
            // `to` should equal myIdentity (relay routed by it). We
            // re-read but don't validate — a malicious relay forwarding
            // someone else's frame to us still has to clear the
            // sealed-sender contact gate at the next layer.
            guard cursor.u16Blob() != nil else { return }
            guard cursor.skip(4) else { return }     // ttl_seconds
            guard cursor.u16Blob() != nil else { return } // token (Phase 3)
            let sealed = Data(cursor.rest())
            if type == Self.frameTypeSend {
                DispatchQueue.main.async {
                    delegate?.relayClient(client, didReceiveSealedSend: sealed)
                }
            } else {
                DispatchQueue.main.async {
                    delegate?.relayClient(client, didReceiveAck: sealed)
                }
            }
        case Self.frameTypeBundleRequest:
            guard cursor.u16Blob() != nil else { return }
            guard let from = cursor.u16Blob() else { return }
            DispatchQueue.main.async {
                delegate?.relayClient(client, didReceiveBundleRequestFrom: from, fromDevice: 1)
            }
        case Self.frameTypeBundleResponse:
            guard cursor.u16Blob() != nil else { return }
            guard let from = cursor.u16Blob() else { return }
            let bundle = Data(cursor.rest())
            DispatchQueue.main.async {
                delegate?.relayClient(client, didReceiveBundleFrom: from, fromDevice: 1, bundle: bundle)
            }
        case Self.frameTypeChainSeedDelivery:
            // Wire body: u16 to + u16 from + sealed envelope bytes.
            // The relay's per-(from, to) rate-limit gate fired before
            // we ever saw this frame; the host enforces the inner-
            // kind and contact-gate after decryption.
            guard cursor.u16Blob() != nil else { return }
            guard let from = cursor.u16Blob() else { return }
            let sealed = Data(cursor.rest())
            DispatchQueue.main.async {
                delegate?.relayClient(
                    client,
                    didReceiveChainSeedFrom: from,
                    fromDevice: 1,
                    sealedCiphertext: sealed,
                )
            }
        case Self.frameTypeStatusResponse:
            noteStatusAnswer()
            // Layout and strictness: `RelayWire.parseStatusResponse` — a truncated /
            // malformed STATUS_RESPONSE is a relay implementation bug, not a value
            // the host should attempt to display.
            guard let parsed = RelayWire.parseStatusResponse(body: Data(payload.dropFirst())) else { return }
            let status = RelayStatus(
                protocolVersion: parsed.protocolVersion,
                gitDirty: parsed.gitDirty,
                crateVersion: String(data: parsed.crateVersion, encoding: .utf8) ?? "",
                gitSha: String(data: parsed.gitSha, encoding: .utf8) ?? "",
                binarySha256: parsed.binarySha256,
            )
            DispatchQueue.main.async {
                delegate?.relayClient(client, didReceiveStatus: status)
            }
        case Self.frameTypeChainNotice:
            // Exactly 17 body bytes (`RelayWire.parseChainNotice`); anything else is ignored like an unknown type.
            guard let notice = RelayWire.parseChainNotice(body: Data(payload.dropFirst())) else { return }
            DispatchQueue.main.async {
                delegate?.relayClient(client, didReceiveChainNotice: notice.reason, chainID: notice.chainID)
            }
        default:
            break
        }
    }

    /// Version 4 receive for the five addressed frame types. Returns false for
    /// any other type (handled by the common switch); a malformed addressed
    /// frame is consumed and dropped, as a version 3 one is.
    private func handleV4Addressed(type: UInt8, body: Data) -> Bool {
        let delegate = self.delegate
        let client = self
        switch type {
        case Self.frameTypeSend, Self.frameTypeAck:
            guard let parsed = RelayWire.parseRouted(version: 4, body: body) else { return true }
            let sealed = parsed.sealed
            if type == Self.frameTypeSend {
                DispatchQueue.main.async { delegate?.relayClient(client, didReceiveSealedSend: sealed) }
            } else {
                DispatchQueue.main.async { delegate?.relayClient(client, didReceiveAck: sealed) }
            }
            return true
        case Self.frameTypeBundleRequest:
            guard let parsed = RelayWire.parseBundleRequest(version: 4, body: body) else { return true }
            DispatchQueue.main.async {
                delegate?.relayClient(client, didReceiveBundleRequestFrom: parsed.from, fromDevice: parsed.fromDevice)
            }
            return true
        case Self.frameTypeBundleResponse:
            guard let parsed = RelayWire.parseFromAddressed(version: 4, body: body) else { return true }
            DispatchQueue.main.async {
                delegate?.relayClient(client, didReceiveBundleFrom: parsed.from, fromDevice: parsed.fromDevice, bundle: parsed.rest)
            }
            return true
        case Self.frameTypeChainSeedDelivery:
            guard let parsed = RelayWire.parseFromAddressed(version: 4, body: body) else { return true }
            DispatchQueue.main.async {
                delegate?.relayClient(client, didReceiveChainSeedFrom: parsed.from, fromDevice: parsed.fromDevice, sealedCiphertext: parsed.rest)
            }
            return true
        default:
            return false
        }
    }

    private func appendU16Blob(_ out: inout Data, _ blob: Data) {
        let len = UInt16(blob.count).bigEndian
        withUnsafeBytes(of: len) { out.append(contentsOf: $0) }
        out.append(blob)
    }
}

// MARK: - Per-relay fanout verdict (D3)

/// Outcome of one SEND attempt against one relay in the fanout. D3's
/// app-side fanout broadcasts every frame to every ready
/// `RelayClient`; each broadcast resolves to one of these. The
/// recipient ACK is end-to-end (sealed envelope back from peer) and
/// lives at a higher tier — these outcomes are strictly relay-layer:
/// "did this relay accept the bytes on the wire?".
public enum RelayOutcome: Sendable, Equatable {
    /// The relay accepted the SEND. With three independent onions,
    /// a single `.ack` is sufficient — the recipient's libsignal
    /// dedupe (`SealedSenderResult.isDuplicate`) drops the redundant
    /// copies on receive (D3, `docs/relay-architecture.md`).
    case ack
    /// The relay refused the SEND with an in-band reason (e.g.
    /// delivery-token replay, malformed frame). The string is
    /// diagnostic only; the verdict logic treats it as a per-relay
    /// failure that can still be redundantly covered by a sibling.
    case nack(reason: String)
    /// The send was written but no acknowledgement arrived inside
    /// the per-relay timeout. Treated identically to `.nack` for
    /// verdict purposes — one relay's silence does not condemn the
    /// fanout.
    case timeout
    /// The underlying socket failed before the SEND could complete
    /// (NWConnection error / SOCKS reset / FIN mid-write). Same
    /// failure semantics as `.nack` for verdict purposes.
    case networkError(String)
    /// This relay was not in a `.connected` state at submission
    /// time, so the SEND was never attempted on it. Distinguished
    /// from `.networkError` so the diagnostic output reflects what
    /// actually happened on the wire vs. what was skipped.
    case notAttempted
}

/// Aggregate sender-side verdict over a fanout of `RelayOutcome`s.
/// Computed by `relayFanoutVerdict(_:)`; consumed by the host to
/// decide whether to mark the outbox entry `relayed`, hold it
/// `pending` for retry, or stamp it `failed`.
public enum SendVerdict: Sendable, Equatable {
    /// At least one relay in the fanout accepted the bytes. With
    /// stateless multi-onion routing, ONE acceptance is sufficient
    /// for end-to-end delivery — the duplicate copies on the other
    /// relays are dropped by libsignal's receive-side dedupe. The
    /// outbox entry transitions to ✓ (single tick).
    case delivered
    /// No relay accepted yet, but retry is meaningful: at least one
    /// outcome is `.timeout` / `.networkError` / `.notAttempted`,
    /// which can resolve on a subsequent attempt. `retryAfter` is a
    /// hint for the host's retry scheduler; the host's own backoff
    /// timer is the authoritative cadence.
    case pending(retryAfter: TimeInterval)
    /// Every relay in the fanout produced a hard refusal (`.nack`)
    /// and there is no transient outcome left to retry against.
    /// The outbox entry transitions to ✗.
    case failed(reason: String)
}

/// Pure aggregator over a per-relay outcome list. Matches the truth
/// table for D3 fanout:
///
///   | ACK results              | Verdict                |
///   |--------------------------|------------------------|
///   | ≥1 of N `.ack`           | `.delivered`           |
///   | 0 `.ack`, ≥1 retryable   | `.pending(retryAfter)` |
///   | 0 `.ack`, all `.nack`    | `.failed(reason)`      |
///   | empty input              | `.failed("empty …")`   |
///
/// "Retryable" = `.timeout` ∪ `.networkError` ∪ `.notAttempted`.
/// "Hard refusal" = `.nack` only — `.nack` reasons are token replay,
/// chain mismatch, or malformed frames; those won't fix themselves
/// by retrying against the same relay.
public func relayFanoutVerdict(_ outcomes: [RelayOutcome]) -> SendVerdict {
    if outcomes.isEmpty {
        return .failed(reason: "empty fanout (no relays attempted)")
    }
    if outcomes.contains(.ack) {
        return .delivered
    }
    // No ACK anywhere. If any outcome is potentially-transient,
    // surface as pending; the host's retry timer will pick it up.
    let hasRetryable = outcomes.contains { outcome in
        switch outcome {
        case .timeout, .networkError, .notAttempted:
            return true
        case .ack, .nack:
            return false
        }
    }
    if hasRetryable {
        return .pending(retryAfter: 30)
    }
    // Every outcome is `.nack`. Concatenate reasons for the
    // diagnostic; the host displays a single ✗ either way, but the
    // reason string lands in the qa log for forensics.
    let reasons = outcomes.compactMap { outcome -> String? in
        if case let .nack(reason) = outcome { return reason }
        return nil
    }
    let joined = reasons.isEmpty ? "all relays refused" : reasons.joined(separator: "; ")
    return .failed(reason: joined)
}

private struct Cursor {
    var buf: Data
    init(_ buf: Data) { self.buf = buf }
    mutating func u8() -> UInt8? {
        guard let b = buf.first else { return nil }
        buf = buf.dropFirst()
        return b
    }
    mutating func u16() -> UInt16? {
        guard buf.count >= 2 else { return nil }
        // loadUnaligned: Data slice offsets are arbitrary — `load` would trap.
        let v = buf.prefix(2).withUnsafeBytes { ptr in
            UInt16(bigEndian: ptr.loadUnaligned(as: UInt16.self))
        }
        buf = buf.dropFirst(2)
        return v
    }
    mutating func u16Blob() -> Data? {
        guard let n = u16() else { return nil }
        guard buf.count >= Int(n) else { return nil }
        let blob = buf.prefix(Int(n))
        buf = buf.dropFirst(Int(n))
        return Data(blob)
    }
    mutating func skip(_ n: Int) -> Bool {
        guard buf.count >= n else { return false }
        buf = buf.dropFirst(n)
        return true
    }
    mutating func u32() -> UInt32? {
        guard buf.count >= 4 else { return nil }
        let v = buf.prefix(4).withUnsafeBytes { ptr in
            UInt32(bigEndian: ptr.loadUnaligned(as: UInt32.self))
        }
        buf = buf.dropFirst(4)
        return v
    }
    mutating func take(_ n: Int) -> Data? {
        guard buf.count >= n else { return nil }
        let blob = buf.prefix(n)
        buf = buf.dropFirst(n)
        return Data(blob)
    }
    mutating func rest() -> Data {
        let r = buf
        buf = Data()
        return r
    }
}

/// Resumes a continuation exactly once, whichever of "the send finished" and "the wait ran out" happens first.
private final class SendOutcomeGate: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Bool, Never>?

    init(_ continuation: CheckedContinuation<Bool, Never>) { self.continuation = continuation }

    func finish(_ value: Bool) {
        lock.lock()
        let pending = continuation
        continuation = nil
        lock.unlock()
        pending?.resume(returning: value)
    }
}
