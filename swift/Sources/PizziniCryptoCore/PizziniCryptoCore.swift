// Idiomatic Swift wrapper over the Rust crypto-core C ABI.
//
// All cryptographic state lives on the Rust side; Swift only marshals bytes
// across the FFI boundary.

import Foundation
import PizziniCryptoCoreFFI

public enum PizziniCryptoCore {
    /// The native crypto-core library version, read across the FFI bridge.
    public static var version: String {
        guard let cString = pizzini_crypto_core_version() else { return "" }
        return String(cString: cString)
    }
}

// MARK: - Identity

/// A long-term identity keypair, in libsignal's serialized form.
public struct IdentityKeyPair: Sendable {
    public let bytes: Data

    public init(bytes: Data) {
        self.bytes = bytes
    }

    /// Generate a fresh identity keypair using the OS CSPRNG.
    public static func generate() throws -> IdentityKeyPair {
        var buffer = [UInt8](repeating: 0, count: 256)
        var len: UInt = 0
        let rc = buffer.withUnsafeMutableBufferPointer { ptr in
            pizzini_identity_keypair_generate(ptr.baseAddress, UInt(ptr.count), &len)
        }
        switch rc {
        case PIZZINI_OK:
            return IdentityKeyPair(bytes: Data(buffer.prefix(Int(len))))
        case PIZZINI_ERR_BUFFER_TOO_SMALL:
            throw CryptoCoreError.bufferTooSmall(required: Int(len))
        case PIZZINI_ERR_INVALID_ARG:
            throw CryptoCoreError.invalidArgument
        default:
            throw CryptoCoreError.unknown(code: rc)
        }
    }
}

// MARK: - Per-device session store

/// Owns one libsignal `InMemSignalProtocolStore` on the Rust side. Use this
/// for real two-device messaging: each device has one Session, peers exchange
/// PreKey bundles out-of-band, then send / receive via the sealed-sender wire
/// bytes (`sealSend` / `sealReceive`).
public final class Session: @unchecked Sendable {
    private var handle: OpaquePointer?
    /// The signing closure of an external `Q_dev` key; the core holds a pointer to it, so it lives as long as the session.
    private var pqSignerBox: PQSignerBox?

    /// Create a session for a brand-new identity (fresh keypair, fresh
    /// registration id). Persist `identityKeypairBytes` in Keychain to
    /// rehydrate the same identity later.
    public init() throws {
        guard let h = pizzini_store_new(nil, 0) else {
            throw CryptoCoreError.internalError
        }
        self.handle = h
    }

    /// Rehydrate identity only. Loses session/prekey state — for full
    /// continuity (sessions, ratchet) use `init(serialized:)` instead.
    public init(identitySeed seed: Data) throws {
        let h = seed.withUnsafeBytes { (ptr: UnsafeRawBufferPointer) -> OpaquePointer? in
            pizzini_store_new(ptr.bindMemory(to: UInt8.self).baseAddress, UInt(seed.count))
        }
        guard let h else { throw CryptoCoreError.internalError }
        self.handle = h
    }

    /// Rehydrate the full store (identity + prekeys + per-peer sessions)
    /// from the bytes returned by `serialize()`. Pair every meaningful
    /// state change in the host with a fresh `serialize()` to keep on-disk
    /// state in sync.
    public init(serialized blob: Data) throws {
        let h = blob.withUnsafeBytes { (ptr: UnsafeRawBufferPointer) -> OpaquePointer? in
            pizzini_store_new_from_serialized(
                ptr.bindMemory(to: UInt8.self).baseAddress, UInt(blob.count)
            )
        }
        guard let h else { throw CryptoCoreError.internalError }
        self.handle = h
    }

    deinit {
        if let h = handle {
            pizzini_store_free(h)
        }
    }

    /// Bytes to persist in Keychain — opaque libsignal IdentityKeyPair.
    public func identityKeypairBytes() throws -> Data {
        try readBlob { handle, buf, cap, len in
            pizzini_store_identity_keypair(handle, buf, cap, len)
        }
    }

    /// Routing peer-id: 33-byte serialized public IdentityKey. Pass this to
    /// the relay and to peers as your address.
    public func identityPublic() throws -> Data {
        try readBlob { handle, buf, cap, len in
            pizzini_store_identity_public(handle, buf, cap, len)
        }
    }

    /// Generate a fresh PreKey bundle (rotates one-time / signed / Kyber
    /// pre-keys), persist them in the store, and return the wire bytes.
    public func publishBundle() throws -> Data {
        try readBlob(initialCap: 4096) { handle, buf, cap, len in
            pizzini_store_publish_bundle(handle, buf, cap, len)
        }
    }

    /// Bundle for one requester: carries this device's proof behind it when the
    /// requester's app understands device lists (we hold its list, or it has
    /// sent us a proof). Anyone else gets the plain bundle old apps parse.
    public func publishBundle(for requester: Data) throws -> Data {
        guard let handle else { throw CryptoCoreError.invalidArgument }
        var buf = [UInt8](repeating: 0, count: 4096)
        var len: UInt = 0
        func call() -> Int32 {
            requester.withUnsafeBytes { rp in
                buf.withUnsafeMutableBufferPointer { op in
                    pizzini_store_publish_bundle_for(
                        handle, rp.bindMemory(to: UInt8.self).baseAddress, UInt(requester.count),
                        op.baseAddress, UInt(op.count), &len)
                }
            }
        }
        var rc = call()
        if rc == PIZZINI_ERR_BUFFER_TOO_SMALL { buf = [UInt8](repeating: 0, count: Int(len)); rc = call() }
        try mapRC(rc)
        return Data(buf.prefix(Int(len)))
    }

    // ─── Device keys, list key, device lists (docs/PROTOCOL.md 11.9) ──

    /// This device's own public key (33 bytes). It never leaves the device.
    public func devicePublic() throws -> Data {
        try readBlob(initialCap: 64) { handle, buf, cap, len in pizzini_store_device_public(handle, buf, cap, len) }
    }

    /// The raw device private key, for the single case of a NEW device moving
    /// its key from its throw-away store into the provisioned store.
    public func devicePrivate() throws -> Data {
        try readBlob(initialCap: 64) { handle, buf, cap, len in pizzini_store_device_private(handle, buf, cap, len) }
    }

    public func setDevicePrivate(_ key: Data) throws {
        guard let handle else { throw CryptoCoreError.invalidArgument }
        let rc = key.withUnsafeBytes { p in
            pizzini_store_set_device_private(handle, p.bindMemory(to: UInt8.self).baseAddress, UInt(key.count))
        }
        try mapRC(rc)
    }

    /// The account's list public key, or nil on a device without the list key
    /// (every device but device 1).
    public func listPublic() -> Data? {
        try? readBlob(initialCap: 64) { handle, buf, cap, len in pizzini_store_list_public(handle, buf, cap, len) }
    }

    /// Signature by this device's key over `contextTag`-prefixed `payload` (second signature of HELLO v4).
    public func deviceSign(_ payload: Data, contextTag: Data) throws -> Data {
        var msg = Data()
        var tl = UInt16(contextTag.count).bigEndian
        withUnsafeBytes(of: &tl) { msg.append(contentsOf: $0) }
        msg.append(contextTag)
        msg.append(payload)
        return try readBlob(initialCap: 128) { handle, buf, cap, len in
            msg.withUnsafeBytes { p in
                pizzini_store_device_sign(handle, p.bindMemory(to: UInt8.self).baseAddress, UInt(msg.count), buf, cap, len)
            }
        }
    }

    /// Pin the 16-byte list-key fingerprint a contact card carried. False if refused (not a contact, or a
    /// list under another key is already accepted).
    @discardableResult
    public func pinListFingerprint(identity: Data, fingerprint: Data) -> Bool {
        guard let handle, fingerprint.count == 16 else { return false }
        var pinned: UInt8 = 0
        let rc = identity.withUnsafeBytes { ip in
            fingerprint.withUnsafeBytes { fp in
                pizzini_store_pin_list_fingerprint(
                    handle, ip.bindMemory(to: UInt8.self).baseAddress, UInt(identity.count),
                    fp.bindMemory(to: UInt8.self).baseAddress, &pinned)
            }
        }
        return rc == PIZZINI_OK && pinned != 0
    }

    /// The list-key fingerprint of `identity` (a contact), or of our own account when nil. `fromList` is
    /// true when it comes from an accepted list and false when it is only the one pinned from a card.
    public func listFingerprint(identity: Data?) -> (fingerprint: Data, fromList: Bool)? {
        guard let handle else { return nil }
        var fp = [UInt8](repeating: 0, count: 16)
        var fromList: UInt8 = 0
        let rc: Int32
        if let identity {
            rc = identity.withUnsafeBytes { p in
                pizzini_store_list_fingerprint(handle, p.bindMemory(to: UInt8.self).baseAddress, UInt(identity.count), &fp, &fromList)
            }
        } else {
            rc = pizzini_store_list_fingerprint(handle, nil, 0, &fp, &fromList)
        }
        return rc == PIZZINI_OK ? (Data(fp), fromList != 0) : nil
    }

    /// True if restoring this serialized store gives a primary without its list key (a backup made
    /// before devices got keys). The restore flow explains what that means before it restores.
    public static func blobLacksListKey(_ blob: Data) -> Bool {
        var v: UInt8 = 0
        let rc = blob.withUnsafeBytes { p in
            pizzini_blob_lacks_list_key(p.bindMemory(to: UInt8.self).baseAddress, UInt(blob.count), &v)
        }
        return rc == PIZZINI_OK && v != 0
    }

    /// Make this primary's list key if it has none. Never done implicitly.
    @discardableResult
    public func generateListKey() -> Bool {
        guard let handle else { return false }
        var made: UInt8 = 0
        _ = pizzini_store_generate_list_key(handle, &made)
        return made != 0
    }

    /// The identity a sealed envelope claims to come from; nil if it cannot be opened.
    public func peekSealedSender(_ sealed: Data) -> Data? {
        try? readBlob(initialCap: 64) { handle, buf, cap, len in
            sealed.withUnsafeBytes { p in
                pizzini_store_peek_sealed_sender(handle, p.bindMemory(to: UInt8.self).baseAddress, UInt(sealed.count), buf, cap, len)
            }
        }
    }

    /// True if `id` was assigned to a device at some point.
    public func deviceIDEverAssigned(_ id: UInt8) -> Bool {
        guard let handle else { return false }
        var v: UInt8 = 0
        _ = pizzini_store_device_id_ever_assigned(handle, id, &v)
        return v != 0
    }

    /// Never hand out a device id at or below `maxID` again.
    public func raiseAssignedWatermark(_ maxID: UInt8) {
        guard let handle else { return }
        _ = pizzini_store_raise_assigned_watermark(handle, maxID)
    }

    /// The store as it leaves the device in a backup or a device transfer:
    /// without this device's own key, with the list key.
    public func serializeExport() throws -> Data {
        try readBlob(initialCap: 16384) { handle, buf, cap, len in
            pizzini_store_serialize_export(handle, buf, cap, len)
        }
    }

    /// Rewrite a persisted store blob into its export form (no device key).
    public static func exportBlob(_ blob: Data) throws -> Data {
        try Session(serialized: blob).serializeExport()
    }

    /// One entry of a device list as the signer states it.
    public struct DeviceListEntryInput: Sendable {
        public let id: UInt8
        public let addedAt: UInt64
        public let devicePublic: Data
        public init(id: UInt8, addedAt: UInt64, devicePublic: Data) {
            self.id = id; self.addedAt = addedAt; self.devicePublic = devicePublic
        }
    }

    /// Sign a device list (device 1 only, with the list key). Returns the
    /// signed list in wire form.
    public func signDeviceList(counter: UInt32, entries: [DeviceListEntryInput]) throws -> Data {
        guard let handle else { throw CryptoCoreError.invalidArgument }
        var raw = Data()
        for e in entries {
            guard e.devicePublic.count == 33 else { throw CryptoCoreError.invalidArgument }
            raw.append(e.id)
            var at = e.addedAt.bigEndian
            withUnsafeBytes(of: &at) { raw.append(contentsOf: $0) }
            raw.append(e.devicePublic)
        }
        var buf = [UInt8](repeating: 0, count: 1024)
        var len: UInt = 0
        func call() -> Int32 {
            raw.withUnsafeBytes { rp in
                buf.withUnsafeMutableBufferPointer { op in
                    pizzini_store_sign_device_list(
                        handle, counter, rp.bindMemory(to: UInt8.self).baseAddress, UInt(entries.count),
                        op.baseAddress, UInt(op.count), &len)
                }
            }
        }
        var rc = call()
        if rc == PIZZINI_ERR_BUFFER_TOO_SMALL { buf = [UInt8](repeating: 0, count: Int(len)); rc = call() }
        try mapRC(rc)
        return Data(buf.prefix(Int(len)))
    }

    /// Verify and adopt a signed device list of `owner` (a contact or our own
    /// identity): format, both signatures, the pinned list key (trust on first
    /// use), a counter strictly above the newest accepted one and at most two
    /// days ahead of `now`. On success the receive gate follows the list.
    public func applyDeviceList(owner: Data, signed: Data, now: Date = Date()) throws {
        guard let handle else { throw CryptoCoreError.invalidArgument }
        let rc = owner.withUnsafeBytes { op in
            signed.withUnsafeBytes { sp in
                pizzini_store_apply_device_list(
                    handle, op.bindMemory(to: UInt8.self).baseAddress, UInt(owner.count),
                    sp.bindMemory(to: UInt8.self).baseAddress, UInt(signed.count),
                    UInt64(max(0, now.timeIntervalSince1970)))
            }
        }
        try mapRC(rc)
    }

    /// Counter of the newest accepted list of `identity`.
    public func peerListCounter(identity: Data) -> UInt32? {
        guard let handle else { return nil }
        var has: UInt8 = 0
        var counter: UInt32 = 0
        let rc = identity.withUnsafeBytes { p in
            pizzini_store_peer_list_counter(handle, p.bindMemory(to: UInt8.self).baseAddress, UInt(identity.count), &has, &counter)
        }
        return rc == PIZZINI_OK && has != 0 ? counter : nil
    }

    /// The newest accepted list of `identity` as accepted (signed wire form).
    /// An envelope may carry a newer list than the one the host stores: after
    /// every receive the host compares counters and persists this.
    public func peerListWire(identity: Data) -> Data? {
        try? readBlob(initialCap: 512) { handle, buf, cap, len in
            identity.withUnsafeBytes { p in
                pizzini_store_peer_list_wire(handle, p.bindMemory(to: UInt8.self).baseAddress, UInt(identity.count), buf, cap, len)
            }
        }
    }

    /// True once `identity` has shown that its app understands device keys (we
    /// hold its list, or one of its envelopes carried a proof). Device lists go
    /// only to such contacts: an older app would show an unknown message type.
    public func peerUnderstandsDeviceKeys(identity: Data) -> Bool {
        guard let handle else { return false }
        var v: UInt8 = 0
        let rc = identity.withUnsafeBytes { p in
            pizzini_store_peer_understands_device_keys(handle, p.bindMemory(to: UInt8.self).baseAddress, UInt(identity.count), &v)
        }
        return rc == PIZZINI_OK && v != 0
    }

    /// `max(last published + 1, unix seconds)`.
    public func nextListCounter(now: Date = Date()) -> UInt32 {
        guard let handle else { return 0 }
        var c: UInt32 = 0
        _ = pizzini_store_next_list_counter(handle, UInt64(max(0, now.timeIntervalSince1970)), &c)
        return c
    }

    /// True iff our own accepted list names this device with its current key.
    public func ownDeviceKeyListed() -> Bool {
        guard let handle else { return false }
        var v: UInt8 = 0
        _ = pizzini_store_own_device_key_listed(handle, &v)
        return v != 0
    }

    /// Lowest device id (2 to 5) never assigned and not in `inUse`; nil when none is left.
    public func nextFreeDeviceID(inUse: [UInt8]) -> UInt8? {
        guard let handle else { return nil }
        var id: UInt8 = 0
        let rc = inUse.withUnsafeBufferPointer { p in
            pizzini_store_next_free_device_id(handle, p.baseAddress, UInt(inUse.count), &id)
        }
        return rc == PIZZINI_OK && id != 0 ? id : nil
    }

    /// Remember that `id` was assigned to a device: never handed out again.
    public func markDeviceAssigned(_ id: UInt8) {
        guard let handle else { return }
        _ = pizzini_store_mark_device_assigned(handle, id)
    }

    /// Snapshot the full store (identity, prekeys, sessions) for persisting
    /// to Keychain. Pair with `init(serialized:)` on the next launch.
    public func serialize() throws -> Data {
        try readBlob(initialCap: 16384) { handle, buf, cap, len in
            pizzini_store_serialize(handle, buf, cap, len)
        }
    }

    /// Idempotently track a peer in the persisted index. Call right after
    /// adding a contact (e.g. after a QR scan), before the actual handshake
    /// — so the peer survives `serialize` even if no session exists yet.
    public func registerPeer(peerIdentity: Data) throws {
        guard let handle else { throw CryptoCoreError.invalidArgument }
        let rc = peerIdentity.withUnsafeBytes { ptr in
            pizzini_store_register_peer(
                handle,
                ptr.bindMemory(to: UInt8.self).baseAddress, UInt(peerIdentity.count)
            )
        }
        try mapRC(rc)
    }

    /// Drop a peer's session and remove from the persisted index. Future
    /// messages to or from this identity require a fresh PQXDH handshake.
    ///
    /// With `device`, only that device's session and sender keys are dropped
    /// and the contact stays (a device removed from a contact's device list).
    public func forgetPeer(peerIdentity: Data, device: UInt8? = nil) throws {
        let ref = Session.peerReference(identity: peerIdentity, device: device ?? 1, forceQualified: device != nil && device != 1)
        try forgetPeerReference(ref)
    }

    /// Discard restored ratchets while preserving a contact's established PQ list pin.
    ///
    /// Given the own identity, drops the sessions to the sibling devices (every
    /// device but this one) and touches nothing else: the own identity is
    /// neither forgotten nor registered as a peer.
    public func invalidateRestoredPeer(_ peerIdentity: Data) throws {
        if peerIdentity == (try identityPublic()) {
            let own = try localDevice()
            for device in 1...Session.maxDevices where device != own {
                try forgetPeerReference(Session.peerReference(identity: peerIdentity, device: device, forceQualified: true))
            }
            return
        }
        if pqListStatus(peer: peerIdentity).required {
            for device in 1...Session.maxDevices {
                try forgetPeerReference(Session.peerReference(identity: peerIdentity, device: device, forceQualified: true))
            }
        } else {
            try forgetPeer(peerIdentity: peerIdentity)
        }
        try registerPeer(peerIdentity: peerIdentity)
    }

    private func forgetPeerReference(_ ref: Data) throws {
        guard let handle else { throw CryptoCoreError.invalidArgument }
        let rc = ref.withUnsafeBytes { ptr in
            pizzini_store_forget_peer(
                handle,
                ptr.bindMemory(to: UInt8.self).baseAddress, UInt(ref.count)
            )
        }
        try mapRC(rc)
    }

    /// The user accepted the held new session of a contact device (`CryptoCoreError.sessionReplacement`): the next
    /// PreKey message of that device that replaces its session is committed, within ten minutes and once. Feed the
    /// held frames through `decryptSealed` again afterwards.
    public func acceptSessionReplacement(peer: Data, device: UInt8 = 1) throws {
        guard let handle else { throw CryptoCoreError.invalidArgument }
        let ref = Session.peerReference(identity: peer, device: device, forceQualified: device != 1)
        let rc = ref.withUnsafeBytes { ptr in
            pizzini_store_accept_session_replacement(
                handle,
                ptr.bindMemory(to: UInt8.self).baseAddress, UInt(ref.count)
            )
        }
        try mapRC(rc)
    }

    // MARK: pair key (docs/PROTOCOL.md 11.10)

    /// How a contact stands on the pair key: 0 nothing known yet, 1 exchanging (a contribution crossed, the contact has not
    /// proven it holds the key), 2 enforced (its PreKey messages must carry the initiation tag, its bundles the bundle tag).
    public func pairStatus(peer: Data) -> Int {
        guard let handle else { return 0 }
        let rc = peer.withUnsafeBytes { ptr in
            pizzini_store_pair_status(handle, ptr.bindMemory(to: UInt8.self).baseAddress, UInt(peer.count))
        }
        return rc < 0 ? 0 : Int(rc)
    }

    /// Forget the pair key state of a contact: the user scanned their code again in person, or deleted the contact. The next
    /// contribution they send is adopted as the first one.
    public func pairReset(peer: Data) throws {
        guard let handle else { throw CryptoCoreError.invalidArgument }
        let rc = peer.withUnsafeBytes { ptr in
            pizzini_store_pair_reset(handle, ptr.bindMemory(to: UInt8.self).baseAddress, UInt(peer.count))
        }
        try mapRC(rc)
    }

    // MARK: post-quantum identity (docs/PROTOCOL.md 11.11)

    /// Where a contact stands on the post-quantum identity.
    public struct PQStatus: Equatable, Sendable {
        /// 0 nothing known, 1 the contact announced it understands post-quantum identities, 2 a fingerprint is pinned and its
        /// certificate has not arrived yet, 3 a certificate verified against the pinned fingerprint.
        public let level: Int
        /// Its bundles and PreKey messages must prove it (pinned from a card, or it presented a certificate once).
        public let required: Bool
        /// The pin came from a card the user scanned (not from the first certificate seen).
        public let fromCard: Bool

        public init(level: Int, required: Bool, fromCard: Bool) {
            self.level = level
            self.required = required
            self.fromCard = fromCard
        }
    }

    /// Does this store hold the account's post-quantum identity?
    public var holdsPQIdentity: Bool {
        guard let handle else { return false }
        var v: UInt8 = 0
        return pizzini_store_holds_pq_identity(handle, &v) == PIZZINI_OK && v != 0
    }

    /// Make this primary's post-quantum identity if it has none. Never done implicitly: loading a store does not make one.
    @discardableResult
    public func generatePQIdentity() -> Bool {
        guard let handle else { return false }
        var made: UInt8 = 0
        return pizzini_store_generate_pq_identity(handle, &made) == PIZZINI_OK && made != 0
    }

    /// True if restoring this serialized store gives a primary without its post-quantum identity (a blob from before the key).
    public static func blobLacksPQIdentity(_ blob: Data) -> Bool {
        var v: UInt8 = 0
        let rc = blob.withUnsafeBytes { p in
            pizzini_blob_lacks_pq_identity(p.bindMemory(to: UInt8.self).baseAddress, UInt(blob.count), &v)
        }
        return rc == PIZZINI_OK && v != 0
    }

    /// Our fingerprint `F` (32 bytes) for the contact card (`?q=`) and safety number v2.
    public var ownPQFingerprint: Data? {
        guard let handle else { return nil }
        var out = [UInt8](repeating: 0, count: 32)
        var present: UInt8 = 0
        return pizzini_store_own_pq_fingerprint(handle, &out, &present) == PIZZINI_OK && present != 0 ? Data(out) : nil
    }

    /// Pin the fingerprint a scanned card carried for a contact. True if the pin is new or changed.
    @discardableResult
    public func pinPQFingerprint(identity: Data, fingerprint: Data) -> Bool {
        guard let handle, fingerprint.count == 32 else { return false }
        var changed: UInt8 = 0
        let rc = identity.withUnsafeBytes { ip in
            fingerprint.withUnsafeBytes { fp in
                pizzini_store_pin_pq_fingerprint(
                    handle, ip.bindMemory(to: UInt8.self).baseAddress, UInt(identity.count),
                    fp.bindMemory(to: UInt8.self).baseAddress, &changed)
            }
        }
        return rc == PIZZINI_OK && changed != 0
    }

    public func pqStatus(peer: Data) -> PQStatus {
        guard let handle else { return PQStatus(level: 0, required: false, fromCard: false) }
        var status: UInt8 = 0, required: UInt8 = 0, fromCard: UInt8 = 0
        let rc = peer.withUnsafeBytes { p in
            pizzini_store_pq_status(handle, p.bindMemory(to: UInt8.self).baseAddress, UInt(peer.count), &status, &required, &fromCard)
        }
        return rc == PIZZINI_OK ? PQStatus(level: Int(status), required: required != 0, fromCard: fromCard != 0)
            : PQStatus(level: 0, required: false, fromCard: false)
    }

    /// The fingerprint pinned for a contact (32 bytes), if any.
    public func pqFingerprint(of peer: Data) -> Data? {
        guard let handle else { return nil }
        var out = [UInt8](repeating: 0, count: 32)
        var present: UInt8 = 0
        let rc = peer.withUnsafeBytes { p in
            pizzini_store_pq_fingerprint_of(handle, p.bindMemory(to: UInt8.self).baseAddress, UInt(peer.count), &out, &present)
        }
        return rc == PIZZINI_OK && present != 0 ? Data(out) : nil
    }

    /// The two fingerprints safety number v2 needs for a contact: ours and theirs, or nil while either side has none (the number
    /// then stays v1).
    public func safetyNumberFingerprints(peer: Data) -> (own: Data, theirs: Data)? {
        guard let handle else { return nil }
        var out = [UInt8](repeating: 0, count: 64)
        var present: UInt8 = 0
        let rc = peer.withUnsafeBytes { p in
            pizzini_store_safety_number_fingerprints(handle, p.bindMemory(to: UInt8.self).baseAddress, UInt(peer.count), &out, &present)
        }
        guard rc == PIZZINI_OK, present != 0 else { return nil }
        return (Data(out[0..<32]), Data(out[32..<64]))
    }

    /// A certificate that arrived inside an established session (inner kind 0x17). True if it verified for `peer`, matched what
    /// we pinned and is now pinned; false means nothing changed and the host tells the user.
    public func acceptPQCertificate(peer: Data, certificate: Data) -> Bool {
        guard let handle else { return false }
        var ok: UInt8 = 0
        let rc = peer.withUnsafeBytes { p in
            certificate.withUnsafeBytes { c in
                pizzini_store_accept_pq_certificate(
                    handle, p.bindMemory(to: UInt8.self).baseAddress, UInt(peer.count),
                    c.bindMemory(to: UInt8.self).baseAddress, UInt(certificate.count), &ok)
            }
        }
        return rc == PIZZINI_OK && ok != 0
    }

    /// Our post-quantum certificate (`Q_id`, 5,371 bytes), the one HELLO v5 presents to a relay (docs/PROTOCOL.md 7.14.5). nil
    /// when the store holds no `Q_id`.
    public func pqCertificate() -> Data? {
        guard let handle else { return nil }
        var buf = [UInt8](repeating: 0, count: 5371)
        var len: UInt = 0
        let rc = buf.withUnsafeMutableBufferPointer { out in
            pizzini_store_pq_certificate(handle, out.baseAddress, UInt(out.count), &len)
        }
        return rc == PIZZINI_OK ? Data(buf.prefix(Int(len))) : nil
    }

    /// `Q_id`'s ML-DSA-65 signature (3,309 bytes) over the message of a relay HELLO v5, under the context
    /// `pizzini.pq.hello.v1`. `message` is signed verbatim. nil when the store holds no `Q_id`.
    public func pqSignRelayHello(_ message: Data) -> Data? {
        guard let handle else { return nil }
        var buf = [UInt8](repeating: 0, count: 3309)
        var len: UInt = 0
        let rc = message.withUnsafeBytes { m in
            buf.withUnsafeMutableBufferPointer { out in
                pizzini_store_pq_sign_relay_hello(
                    handle, m.bindMemory(to: UInt8.self).baseAddress ?? UnsafePointer(bitPattern: 1)!, UInt(message.count),
                    out.baseAddress, UInt(out.count), &len)
            }
        }
        return rc == PIZZINI_OK ? Data(buf.prefix(Int(len))) : nil
    }

    /// Our certificate for the inner message that delivers it to `peer`, once: the call marks it delivered. nil when there is
    /// nothing to send (the contact did not announce a post-quantum identity, or it was sent already).
    public func pqCertificateForDelivery(peer: Data) -> Data? {
        guard let handle else { return nil }
        var buf = [UInt8](repeating: 0, count: 5371)
        var len: UInt = 0
        let rc = peer.withUnsafeBytes { p in
            buf.withUnsafeMutableBufferPointer { out in
                pizzini_store_pq_certificate_for_delivery(
                    handle, p.bindMemory(to: UInt8.self).baseAddress, UInt(peer.count), out.baseAddress, UInt(out.count), &len)
            }
        }
        return rc == PIZZINI_OK ? Data(buf.prefix(Int(len))) : nil
    }

    /// True once per contact, the first time the safety number with `peer` can be version 2 (both fingerprints known): the host
    /// tells the user why it changed. Marked in the store, so also once after a restore.
    public func takeSafetyNumberUpgrade(peer: Data) -> Bool {
        guard let handle else { return false }
        var out: UInt8 = 0
        let rc = peer.withUnsafeBytes { p in
            pizzini_store_take_safety_number_upgrade(handle, p.bindMemory(to: UInt8.self).baseAddress, UInt(peer.count), &out)
        }
        return rc == PIZZINI_OK && out != 0
    }

    /// Forget a contact's post-quantum state: the contact was deleted.
    public func pqReset(peer: Data) throws {
        guard let handle else { throw CryptoCoreError.invalidArgument }
        let rc = peer.withUnsafeBytes { ptr in
            pizzini_store_pq_reset(handle, ptr.bindMemory(to: UInt8.self).baseAddress, UInt(peer.count))
        }
        try mapRC(rc)
    }

    // MARK: Post-quantum device lists, device keys and group signatures (docs/PROTOCOL.md 11.12)

    /// This store holds `Q_list`, the account's post-quantum list key (device 1 only).
    public var holdsPQListKey: Bool {
        guard let handle else { return false }
        var v: UInt8 = 0
        return pizzini_store_holds_pq_list_key(handle, &v) == PIZZINI_OK && v != 0
    }

    /// Make `Q_list` if this primary has none. Never implicit: loading a store does not make one.
    @discardableResult
    public func generatePQListKey() -> Bool {
        guard let handle else { return false }
        var made: UInt8 = 0
        return pizzini_store_generate_pq_list_key(handle, &made) == PIZZINI_OK && made != 0
    }

    /// This device's `Q_dev` public key (1,952 bytes): the external key if one was registered, else the software key.
    public var ownPQDevicePublic: Data? {
        try? readBlob(initialCap: 1952) { handle, buf, cap, len in
            pizzini_store_own_pq_device_public(handle, buf, cap, len)
        }
    }

    /// A `Q_dev` key that stays outside the core (a Secure Enclave key): its public key and a signing closure
    /// `(message, FIPS 204 context) -> signature or nil`. Not persisted: register it again after every load. `nil` goes back to the
    /// software key. The caller makes sure the key and the closure belong together.
    @discardableResult
    public func setPQDeviceSigner(publicKey: Data?, sign: (@Sendable (Data, Data) -> Data?)?) -> Bool {
        guard let handle else { return false }
        guard let publicKey, let sign else {
            let ok = pizzini_store_set_pq_device_signer(handle, nil, 0, nil, nil) == PIZZINI_OK
            pqSignerBox = nil
            return ok
        }
        let box = PQSignerBox(sign)
        let rc = publicKey.withUnsafeBytes { pk in
            pizzini_store_set_pq_device_signer(
                handle, pk.bindMemory(to: UInt8.self).baseAddress, UInt(publicKey.count), pqSignCallback,
                Unmanaged.passUnretained(box).toOpaque())
        }
        guard rc == PIZZINI_OK else { return false }
        pqSignerBox = box
        return true
    }

    /// Attest `list` (a list this device signed): the object the host sends as inner kind 0x18 next to the classical list.
    /// Device 1 with `Q_list` only.
    public func signPQAttestation(list: Data) -> Data? {
        try? readBlob(initialCap: 10_000) { handle, buf, cap, len in
            list.withUnsafeBytes { l in
                pizzini_store_sign_pq_attestation(handle, l.bindMemory(to: UInt8.self).baseAddress, UInt(list.count), buf, cap, len)
            }
        }
    }

    /// Our newest attestation does not match our list and the `Q_dev` keys we know (a linked device registered, or none was made yet).
    public var ownPQAttestationStale: Bool {
        guard let handle else { return false }
        var v: UInt8 = 0
        return pizzini_store_own_pq_attestation_stale(handle, &v) == PIZZINI_OK && v != 0
    }

    /// The attestation to send `peer` as inner kind 0x18, once per own list counter, only to a contact that announced support.
    public func pqListObjectForDelivery(peer: Data) -> Data? {
        try? readBlob(initialCap: 10_000) { handle, buf, cap, len in
            peer.withUnsafeBytes { p in
                pizzini_store_pq_list_object_for_delivery(handle, p.bindMemory(to: UInt8.self).baseAddress, UInt(peer.count), buf, cap, len)
            }
        }
    }

    /// The send of the attestation did not happen: offer it again.
    public func forgetPQListObjectSent(peer: Data) {
        guard let handle else { return }
        _ = peer.withUnsafeBytes { p in
            pizzini_store_forget_pq_list_object_sent(handle, p.bindMemory(to: UInt8.self).baseAddress, UInt(peer.count))
        }
    }

    /// Verify an attestation object of `owner` (a contact, or our own account on a linked device) and hold it until the classical
    /// list inside is adopted by `applyDeviceList`, which then pins it. Returns that classical list. Throws `.pqListNeedsCertificate`
    /// (kept; see `takePendingPQList`), `.pqListRefused`, `.listStale`, `.listCounterTooFar`, `.badSignature`, `.listKeyMismatch`.
    public func stagePQDeviceList(owner: Data, object: Data, now: Date = Date()) throws -> Data {
        try readBlob(initialCap: 600) { handle, buf, cap, len in
            owner.withUnsafeBytes { o in
                object.withUnsafeBytes { b in
                    pizzini_store_stage_pq_device_list(
                        handle, o.bindMemory(to: UInt8.self).baseAddress, UInt(owner.count),
                        b.bindMemory(to: UInt8.self).baseAddress, UInt(object.count),
                        UInt64(max(0, now.timeIntervalSince1970)), buf, cap, len)
                }
            }
        }
    }

    /// An attestation of `owner` that arrived before its certificate, once the certificate is known.
    public func takePendingPQList(owner: Data) -> Data? {
        try? readBlob(initialCap: 10_000) { handle, buf, cap, len in
            owner.withUnsafeBytes { p in
                pizzini_store_take_pending_pq_list(handle, p.bindMemory(to: UInt8.self).baseAddress, UInt(owner.count), buf, cap, len)
            }
        }
    }

    public struct PQListStatus: Equatable, Sendable {
        /// 0 nothing seen, 1 the contact announced support, 2 an attestation is pinned.
        public let level: Int
        /// A classical list of this account is only adopted together with an attestation.
        public let required: Bool
        public init(level: Int, required: Bool) {
            self.level = level
            self.required = required
        }
    }

    public func pqListStatus(peer: Data) -> PQListStatus {
        guard let handle else { return PQListStatus(level: 0, required: false) }
        var status: UInt8 = 0
        var required: UInt8 = 0
        let rc = peer.withUnsafeBytes { p in
            pizzini_store_pq_list_status(handle, p.bindMemory(to: UInt8.self).baseAddress, UInt(peer.count), &status, &required)
        }
        return rc == PIZZINI_OK ? PQListStatus(level: Int(status), required: required != 0) : PQListStatus(level: 0, required: false)
    }

    /// `SHA-256` of the pinned `Q_list` of `peer` (32 bytes), for the safety number screen.
    public func pqListFingerprint(peer: Data) -> Data? {
        guard let handle else { return nil }
        var out = [UInt8](repeating: 0, count: 32)
        var present: UInt8 = 0
        let rc = peer.withUnsafeBytes { p in
            pizzini_store_pq_list_fingerprint(handle, p.bindMemory(to: UInt8.self).baseAddress, UInt(peer.count), &out, &present)
        }
        return rc == PIZZINI_OK && present != 0 ? Data(out) : nil
    }

    /// The devices the newest attestation of `peer` names: `(id, has a Q_dev)`.
    public func pqListDevices(peer: Data) -> [(id: UInt8, hasDeviceKey: Bool)] {
        guard let raw = try? readBlob(initialCap: 5 * 33, { handle, buf, cap, len in
            peer.withUnsafeBytes { p in
                pizzini_store_pq_list_devices(handle, p.bindMemory(to: UInt8.self).baseAddress, UInt(peer.count), buf, cap, len)
            }
        }) else { return [] }
        let bytes = [UInt8](raw)
        return stride(from: 0, to: bytes.count - 32, by: 33).map { i in
            (id: bytes[i], hasDeviceKey: bytes[(i + 1)..<(i + 33)].contains { $0 != 0 })
        }
    }

    /// This device can sign version 3 group objects (device 1, `Q_id`, `Q_dev`, and our attestation names that `Q_dev`).
    public var pqGroupReady: Bool {
        guard let handle else { return false }
        var v: UInt8 = 0
        return pizzini_store_pq_group_ready(handle, &v) == PIZZINI_OK && v != 0
    }

    /// We can verify the version 3 group objects of `peer` and it can verify ours.
    public func pqGroupCapable(peer: Data) -> Bool {
        guard let handle else { return false }
        var v: UInt8 = 0
        let rc = peer.withUnsafeBytes { p in
            pizzini_store_pq_group_capable(handle, p.bindMemory(to: UInt8.self).baseAddress, UInt(peer.count), &v)
        }
        return rc == PIZZINI_OK && v != 0
    }

    public enum PQGroupObject: UInt8, Sendable {
        case op = 1
        case bootstrap = 2
    }

    /// The post-quantum block (8,576 bytes) of a version 3 group object over `prefix`, the classical encoding up to and including
    /// the XEd25519 signature. nil unless this device is device 1 with every key.
    public func pqSignGroup(_ kind: PQGroupObject, prefix: Data) -> Data? {
        try? readBlob(initialCap: 10_000) { handle, buf, cap, len in
            prefix.withUnsafeBytes { p in
                pizzini_store_pq_sign_group(handle, kind.rawValue, p.bindMemory(to: UInt8.self).baseAddress, UInt(prefix.count), buf, cap, len)
            }
        }
    }

    public enum PQGroupVerdict: Sendable {
        case valid
        case invalid
        /// No certificate or attestation of the operator to check against yet.
        case needMaterial
    }

    public func pqVerifyGroup(operatorIdentity: Data, kind: PQGroupObject, prefix: Data, block: Data) -> PQGroupVerdict {
        guard let handle else { return .needMaterial }
        var verdict: UInt8 = 1
        let rc = operatorIdentity.withUnsafeBytes { o in
            prefix.withUnsafeBytes { p in
                block.withUnsafeBytes { b in
                    pizzini_store_pq_verify_group(
                        handle, o.bindMemory(to: UInt8.self).baseAddress, UInt(operatorIdentity.count), kind.rawValue,
                        p.bindMemory(to: UInt8.self).baseAddress, UInt(prefix.count),
                        b.bindMemory(to: UInt8.self).baseAddress, UInt(block.count), &verdict)
                }
            }
        }
        guard rc == PIZZINI_OK else { return .invalid }
        return verdict == 0 ? .valid : (verdict == 2 ? .needMaterial : .invalid)
    }

    /// Tests only: behave like an app of phase 2 (no attestation, no device proof, no capability record).
    public func emulateAppWithoutPQLists(_ on: Bool) {
        guard let handle else { return }
        _ = pizzini_store_emulate_app_without_pq_lists(handle, on ? 1 : 0)
    }

    /// A pairing code is about to be shown (docs/PROTOCOL.md 11.10, "Re-pairing"): a fresh 32 byte secret, valid ten minutes.
    public func newRepairOffer() -> Data? {
        guard let handle else { return nil }
        var out = [UInt8](repeating: 0, count: 32)
        return pizzini_store_new_repair_offer(handle, &out) == PIZZINI_OK ? Data(out) : nil
    }

    /// The user scanned the pairing code of a contact in person; `secret` is the 32 bytes in it. False for an unknown contact.
    public func acceptRepairSecret(peer: Data, secret: Data) -> Bool {
        guard let handle, secret.count == 32 else { return false }
        let rc = peer.withUnsafeBytes { p in
            secret.withUnsafeBytes { s in
                pizzini_store_accept_repair_secret(
                    handle, p.bindMemory(to: UInt8.self).baseAddress, UInt(peer.count), s.bindMemory(to: UInt8.self).baseAddress
                )
            }
        }
        return rc == 1
    }

    /// A pairing code we showed can still be scanned: a bundle request is answered without the usual cooldown.
    public var hasLiveRepairOffer: Bool {
        guard let handle else { return false }
        return pizzini_store_has_live_repair_offer(handle) == 1
    }

    /// Contacts that scanned a code of ours since the last call; what the host held from them is stale.
    public func takeRepairAdopted() -> [Data] {
        guard let handle else { return [] }
        var out = [UInt8](repeating: 0, count: 33 * 8)
        var len: UInt = 0
        guard pizzini_store_take_repair_adopted(handle, &out, UInt(out.count), &len) == PIZZINI_OK, len > 0 else { return [] }
        let all = Data(out.prefix(Int(len)))
        return stride(from: 0, to: all.count, by: 33).map { all.subdata(in: $0..<min($0 + 33, all.count)) }
    }

    /// Give the store made for another device of this account (a linked device being provisioned) the pair root and what this
    /// device knows of each contact's contribution, so the new device's first sessions carry the initiation tag. The primary
    /// makes its root first if it has none.
    public func sharePairState(with other: Session) throws {
        guard let handle, let otherHandle = other.handle else { throw CryptoCoreError.invalidArgument }
        try mapRC(pizzini_store_share_pair_state(handle, otherHandle))
    }

    /// The host's encoding of the frames it holds for the user (session replacement guard). Kept in the snapshot, so a
    /// restart, or any process that opens it, sees them. Over 600 KiB is refused.
    public func setHeldReplacements(_ blob: Data) throws {
        guard let handle else { throw CryptoCoreError.invalidArgument }
        let rc = blob.withUnsafeBytes { ptr in
            pizzini_store_set_held_replacements(handle, ptr.bindMemory(to: UInt8.self).baseAddress, UInt(blob.count))
        }
        try mapRC(rc)
    }

    public func heldReplacements() throws -> Data {
        guard let handle else { throw CryptoCoreError.invalidArgument }
        var out = [UInt8](repeating: 0, count: 64 * 1024)
        var len: UInt = 0
        var rc = pizzini_store_get_held_replacements(handle, &out, UInt(out.count), &len)
        if rc == PIZZINI_ERR_BUFFER_TOO_SMALL {
            out = [UInt8](repeating: 0, count: Int(len))
            rc = pizzini_store_get_held_replacements(handle, &out, UInt(out.count), &len)
        }
        try mapRC(rc)
        return Data(out.prefix(Int(len)))
    }

    /// Length of the answer `publishBundle(for:)` gives `requester` right now (the bundle, plus the device proof when
    /// the requester holds our list or showed it understands proofs). A decoy has exactly this length.
    public func bundleLength(for requester: Data) throws -> Int {
        guard let handle else { throw CryptoCoreError.invalidArgument }
        var length: UInt = 0
        let rc = requester.withUnsafeBytes { ptr in
            pizzini_store_bundle_length_for(
                handle,
                ptr.bindMemory(to: UInt8.self).baseAddress, UInt(requester.count),
                &length
            )
        }
        try mapRC(rc)
        return Int(length)
    }

    /// Run PQXDH against a peer's bundle. After this, `encrypt`/`decrypt`
    /// against `peerIdentity` will produce / accept real ciphertexts.
    public func initiateSession(peerIdentity: Data, bundle: Data) throws {
        guard let handle else { throw CryptoCoreError.invalidArgument }
        let rc = peerIdentity.withUnsafeBytes { peerPtr in
            bundle.withUnsafeBytes { bundlePtr in
                pizzini_store_initiate_session(
                    handle,
                    peerPtr.bindMemory(to: UInt8.self).baseAddress, UInt(peerIdentity.count),
                    bundlePtr.bindMemory(to: UInt8.self).baseAddress, UInt(bundle.count)
                )
            }
        }
        try mapRC(rc)
    }

    /// Device-qualified peer reference: the 33-byte identity, plus one device
    /// byte when the device is not 1 (docs/PROTOCOL.md 11.9). Device 1 stays
    /// the plain identity so a single-device peer is addressed exactly as before.
    public static func peerReference(identity: Data, device: UInt8, forceQualified: Bool = false) -> Data {
        guard device != 1 || forceQualified else { return identity }
        var d = identity
        d.append(device)
        return d
    }

    /// The device id a pre-key bundle names (bytes 5 to 8, big endian), or nil
    /// for a malformed bundle. A version 3 peer's bundle names device 1.
    public static func bundleDevice(_ bundle: Data) -> UInt8? {
        guard bundle.count >= 9 else { return nil }
        let b = [UInt8](bundle.prefix(9))
        let raw = (UInt32(b[5]) << 24) | (UInt32(b[6]) << 16) | (UInt32(b[7]) << 8) | UInt32(b[8])
        guard raw >= 1, raw <= UInt32(Session.maxDevices) else { return nil }
        return UInt8(raw)
    }

    /// Devices per account (docs/PROTOCOL.md 7.13.6).
    public static let maxDevices: UInt8 = 5

    /// Set this install's device id (1 = primary). Only before any device
    /// session exists; the store refuses afterwards.
    public func setLocalDevice(_ device: UInt8) throws {
        guard let handle else { throw CryptoCoreError.invalidArgument }
        try mapRC(pizzini_store_set_local_device(handle, device))
    }

    /// This install's device id.
    public func localDevice() throws -> UInt8 {
        guard let handle else { throw CryptoCoreError.invalidArgument }
        var d: UInt8 = 0
        try mapRC(pizzini_store_local_device(handle, &d))
        return d
    }

    /// Replace the receive gate of `identity`: only these devices may open
    /// envelopes for it (see `pizzini_store_set_peer_devices`). Pass the list
    /// the host has verified; an identity that was never set accepts device 1.
    public func setPeerDevices(identity: Data, devices: [UInt8]) throws {
        guard let handle else { throw CryptoCoreError.invalidArgument }
        let rc = identity.withUnsafeBytes { idPtr in
            devices.withUnsafeBufferPointer { dPtr in
                pizzini_store_set_peer_devices(
                    handle,
                    idPtr.bindMemory(to: UInt8.self).baseAddress, UInt(identity.count),
                    dPtr.baseAddress, UInt(devices.count)
                )
            }
        }
        try mapRC(rc)
    }

    /// Recipient's published delivery-token verify key (33 bytes —
    /// libsignal-native PublicKey serialize() form). Deterministic per
    /// IdentityKeyPair via HKDF, so a Keychain restore reconstructs it
    /// without a separate signing-key backup. The relay's per-recipient
    /// table maps peer-id → verify-key from each HELLO frame.
    public func deliveryTokenVerifyKey() throws -> Data {
        try readBlob(initialCap: 64) { handle, buf, cap, len in
            pizzini_store_delivery_token_verify_key(handle, buf, cap, len)
        }
    }

    /// Sign `payload` with the local IdentityKey's private half,
    /// domain-separated by `contextTag`.
    ///
    /// The tag is MANDATORY and non-empty. The signed
    /// bytes are `u16_be(tag.count) || tag || payload` — a verifier
    /// reconstructing the same bytes can confirm the signature was
    /// produced for that specific context. A caller that passes a
    /// tag different from the verifier's would get a verify failure
    /// rather than a cross-context-reusable signature.
    ///
    /// Returns the 64-byte Ed25519 signature.
    public func identitySign(_ payload: Data, contextTag: Data) throws -> Data {
        guard let handle else { throw CryptoCoreError.invalidArgument }
        guard !contextTag.isEmpty else { throw CryptoCoreError.invalidArgument }
        var buf = [UInt8](repeating: 0, count: 128)
        var len: UInt = 0
        var rc = contextTag.withUnsafeBytes { tPtr -> Int32 in
            payload.withUnsafeBytes { pPtr -> Int32 in
                buf.withUnsafeMutableBufferPointer { outPtr in
                    pizzini_store_identity_sign_v2(
                        handle,
                        tPtr.baseAddress?.assumingMemoryBound(to: UInt8.self),
                        UInt(contextTag.count),
                        pPtr.baseAddress?.assumingMemoryBound(to: UInt8.self),
                        UInt(payload.count),
                        outPtr.baseAddress,
                        UInt(outPtr.count),
                        &len,
                    )
                }
            }
        }
        if rc == PIZZINI_ERR_BUFFER_TOO_SMALL {
            buf = [UInt8](repeating: 0, count: Int(len))
            rc = contextTag.withUnsafeBytes { tPtr -> Int32 in
                payload.withUnsafeBytes { pPtr -> Int32 in
                    buf.withUnsafeMutableBufferPointer { outPtr in
                        pizzini_store_identity_sign_v2(
                            handle,
                            tPtr.baseAddress?.assumingMemoryBound(to: UInt8.self),
                            UInt(contextTag.count),
                            pPtr.baseAddress?.assumingMemoryBound(to: UInt8.self),
                            UInt(payload.count),
                            outPtr.baseAddress,
                            UInt(outPtr.count),
                            &len,
                        )
                    }
                }
            }
        }
        guard rc == PIZZINI_OK else {
            if rc == PIZZINI_ERR_INVALID_ARG { throw CryptoCoreError.invalidArgument }
            throw CryptoCoreError.internalError
        }
        return Data(buf.prefix(Int(len)))
    }

    /// Pull the issuer's `delivery_token_verify_key` (33 bytes) out of a
    /// BUNDLE_RESPONSE payload without consuming the bundle. Used by iOS
    /// to stash the peer's key on the Contact at pair time so subsequent
    /// TOKEN_ISSUE batches can be authenticated end-to-end via
    /// `verifyDeliveryToken`. F-202/F-401.
    public static func extractBundleVerifyKey(_ bundle: Data) throws -> Data {
        let initialCap = 64
        var buf = [UInt8](repeating: 0, count: initialCap)
        var len: UInt = 0
        var rc = bundle.withUnsafeBytes { bPtr -> Int32 in
            buf.withUnsafeMutableBufferPointer { outPtr in
                pizzini_bundle_extract_verify_key(
                    bPtr.baseAddress?.assumingMemoryBound(to: UInt8.self),
                    UInt(bundle.count),
                    outPtr.baseAddress,
                    UInt(outPtr.count),
                    &len,
                )
            }
        }
        if rc == PIZZINI_ERR_BUFFER_TOO_SMALL {
            buf = [UInt8](repeating: 0, count: Int(len))
            rc = bundle.withUnsafeBytes { bPtr -> Int32 in
                buf.withUnsafeMutableBufferPointer { outPtr in
                    pizzini_bundle_extract_verify_key(
                        bPtr.baseAddress?.assumingMemoryBound(to: UInt8.self),
                        UInt(bundle.count),
                        outPtr.baseAddress,
                        UInt(outPtr.count),
                        &len,
                    )
                }
            }
        }
        guard rc == PIZZINI_OK else { throw CryptoCoreError.internalError }
        return Data(buf.prefix(Int(len)))
    }

    /// Verify an XEd25519 signature `sig` over `message`, claimed to
    /// have been produced by the `IdentityKey` whose 33-byte serialized
    /// public half is `identityPub`. Returns `true` on a valid
    /// signature, `false` if the signature does not match. Throws
    /// `CryptoCoreError.invalidArgument` for length / null mismatches.
    ///
    /// Used by the Swift host to authenticate signed `GroupOp` log
    /// entries: the operator's identity-public is embedded in the op
    /// header and the recipient verifies the signature before applying
    /// the op or persisting it. Stateless — does not require a live
    /// `Session` because verification is a public-key operation.
    public static func verifyIdentitySignature(
        identityPub: Data,
        message: Data,
        signature: Data,
        contextTag: Data,
    ) throws -> Bool {
        guard !contextTag.isEmpty else { throw CryptoCoreError.invalidArgument }
        let rc = identityPub.withUnsafeBytes { idPtr -> Int32 in
            contextTag.withUnsafeBytes { tagPtr -> Int32 in
                message.withUnsafeBytes { msgPtr -> Int32 in
                    signature.withUnsafeBytes { sigPtr -> Int32 in
                        pizzini_verify_identity_signature_v2(
                            idPtr.baseAddress?.assumingMemoryBound(to: UInt8.self),
                            UInt(identityPub.count),
                            tagPtr.baseAddress?.assumingMemoryBound(to: UInt8.self),
                            UInt(contextTag.count),
                            msgPtr.baseAddress?.assumingMemoryBound(to: UInt8.self),
                            UInt(message.count),
                            sigPtr.baseAddress?.assumingMemoryBound(to: UInt8.self),
                            UInt(signature.count),
                        )
                    }
                }
            }
        }
        switch rc {
        case PIZZINI_OK:
            return true
        case PIZZINI_ERR_BAD_SIGNATURE:
            return false
        case PIZZINI_ERR_INVALID_ARG:
            throw CryptoCoreError.invalidArgument
        default:
            throw CryptoCoreError.internalError
        }
    }

    /// Verify a FIPS 205 SLH-DSA-SHA2-128s signature (pure SLH-DSA)
    /// over `message` under the FIPS 205 context string `context`.
    /// Returns `true` for a valid signature and `false` if it does not
    /// verify. Throws `CryptoCoreError.invalidArgument` for a wrong key
    /// or signature size or a context that is empty or longer than 255
    /// bytes. Hash-based, so it stays sound if elliptic-curve or lattice
    /// signatures are broken. Used for the second signature on
    /// transparency-log entries.
    public static func verifySlhDsaSha2_128s(
        publicKey: Data,
        context: Data,
        message: Data,
        signature: Data,
    ) throws -> Bool {
        let rc = publicKey.withUnsafeBytes { pkPtr -> Int32 in
            context.withUnsafeBytes { ctxPtr -> Int32 in
                message.withUnsafeBytes { msgPtr -> Int32 in
                    signature.withUnsafeBytes { sigPtr -> Int32 in
                        pizzini_slh_dsa_sha2_128s_verify(
                            pkPtr.baseAddress?.assumingMemoryBound(to: UInt8.self),
                            UInt(publicKey.count),
                            ctxPtr.baseAddress?.assumingMemoryBound(to: UInt8.self),
                            UInt(context.count),
                            msgPtr.baseAddress?.assumingMemoryBound(to: UInt8.self),
                            UInt(message.count),
                            sigPtr.baseAddress?.assumingMemoryBound(to: UInt8.self),
                            UInt(signature.count),
                        )
                    }
                }
            }
        }
        switch rc {
        case PIZZINI_OK:
            return true
        case PIZZINI_ERR_BAD_SIGNATURE:
            return false
        case PIZZINI_ERR_INVALID_ARG:
            throw CryptoCoreError.invalidArgument
        default:
            throw CryptoCoreError.internalError
        }
    }

    /// Canonical domain-separation tags. Adding a new use-site MUST
    /// add a new tag here rather than reusing an existing one — that
    /// is the entire point of the fix.
    public enum SignatureContext {
        /// HELLO possession proof — included for completeness even
        /// though `RelayClient` constructs the literal directly.
        public static let hello: Data = Data("pizzini.hello.v3".utf8)
        /// `GroupOp` signature (Create / AddMember / RemoveMember /
        /// RotateSenderKey / GroupChat / Rename).
        // v2: GroupOp wire format gained the 32-byte
        // `priorMemberSetRoot` field (verifiable group
        // membership). Bumping the tag in lockstep with the wire
        // bump ensures any in-flight v1 signature fails verification
        // under v2 — no downgrade-attack path that lets a v1 op
        // slip through a v2 verifier.
        public static let groupOp: Data = Data("pizzini.group.op.v2".utf8)
        /// `GroupBootstrap` snapshot signature.
        // v2: GroupBootstrap wire format gained the 32-byte
        // `memberSetRoot` field (self-consistency check the
        // joiner runs against the admin's `members[]` list).
        // Lockstep bump with the v1 → v2 wire change ensures
        // pre-v2 snapshots fail signature verification on a v2
        // joiner — closes the downgrade path.
        public static let groupBootstrap: Data = Data("pizzini.group.bootstrap.v2".utf8)
        /// Device-rekey ed25519 signature used by `ChatStore.requestBundleWithHashcash`.
        public static let deviceRekey: Data = Data("pizzini.device.rekey.v1".utf8)
    }

    /// Mints (or refreshes) the cached SenderCertificate. Production
    /// callers don't need this — `encryptSealed` calls it implicitly —
    /// but it's handy for diagnostics ("can my store actually issue a
    /// cert?") during onboarding.
    @discardableResult
    public func ensureSenderCertificate() throws -> Data {
        try readBlob(initialCap: 1024) { handle, buf, cap, len in
            pizzini_store_ensure_sender_certificate(handle, buf, cap, len)
        }
    }

    /// Sealed-sender SEND. Wraps `plaintext` for `peer`, prefixes the
    /// 16-byte `messageId` and the ratchet's PreKey/Whisper tag at the
    /// USMC layer, and seals the whole thing to the recipient's identity
    /// key. The relay forwards the returned bytes as the SEND v2
    /// payload — `from_id` and `is_prekey` no longer ride at the wire
    /// level.
    ///
    /// `device` addresses one device of `peer` (default 1): its own session,
    /// its own ratchet. The sealed envelope is the same for the relay.
    public func encryptSealed(peer peerIdentity: Data, device: UInt8 = 1, messageId: Data, plaintext: Data) throws -> Data {
        guard let handle else { throw CryptoCoreError.invalidArgument }
        guard messageId.count == 16 else { throw CryptoCoreError.invalidArgument }
        let peer = Session.peerReference(identity: peerIdentity, device: device)
        var sealed = [UInt8](repeating: 0, count: max(plaintext.count + 1024, 4096))
        var sealedLen: UInt = 0
        var rc = peer.withUnsafeBytes { peerPtr -> Int32 in
            messageId.withUnsafeBytes { idPtr -> Int32 in
                plaintext.withUnsafeBytes { ptPtr -> Int32 in
                    sealed.withUnsafeMutableBufferPointer { outPtr in
                        pizzini_store_seal_send(
                            handle,
                            peerPtr.bindMemory(to: UInt8.self).baseAddress, UInt(peer.count),
                            idPtr.bindMemory(to: UInt8.self).baseAddress, UInt(messageId.count),
                            ptPtr.bindMemory(to: UInt8.self).baseAddress, UInt(plaintext.count),
                            outPtr.baseAddress, UInt(outPtr.count), &sealedLen
                        )
                    }
                }
            }
        }
        if rc == PIZZINI_ERR_BUFFER_TOO_SMALL {
            sealed = [UInt8](repeating: 0, count: Int(sealedLen))
            rc = peer.withUnsafeBytes { peerPtr -> Int32 in
                messageId.withUnsafeBytes { idPtr -> Int32 in
                    plaintext.withUnsafeBytes { ptPtr -> Int32 in
                        sealed.withUnsafeMutableBufferPointer { outPtr in
                            pizzini_store_seal_send(
                                handle,
                                peerPtr.bindMemory(to: UInt8.self).baseAddress, UInt(peer.count),
                                idPtr.bindMemory(to: UInt8.self).baseAddress, UInt(messageId.count),
                                ptPtr.bindMemory(to: UInt8.self).baseAddress, UInt(plaintext.count),
                                outPtr.baseAddress, UInt(outPtr.count), &sealedLen
                            )
                        }
                    }
                }
            }
        }
        try mapRC(rc)
        return Data(sealed.prefix(Int(sealedLen)))
    }

    /// Sealed-sender RECEIVE result: the verified sender, the 16-byte
    /// message id (caller owns dedup), and the inner plaintext.
    ///
    /// `isDuplicate == true` means libsignal's ratchet rejected the
    /// inner ciphertext as already-consumed (a retry of a SEND we
    /// already processed). `plaintext` is empty in that case; sender
    /// + messageId are still populated so the host can re-emit a
    /// fresh ACK and shut down the sender's retry loop.
    public struct SealedReceived: Sendable {
        /// The verified 33-byte identity of the sender.
        public let peer: Data
        /// The sender's device id (1 = primary), from its sender certificate.
        /// The gate has already checked it against the device list.
        public let device: UInt8
        public let messageId: Data
        public let plaintext: Data
        public let isDuplicate: Bool
        /// True when the inner ratchet message was a PreKey message, i.e. the
        /// envelope created or replaced the session with `peer`.
        public let wasPrekey: Bool
    }

    /// Sealed-sender RECEIVE. Validates the embedded cert against the
    /// claimed sender's identity_pub (which must be a contact already in
    /// the store's peers list) and decrypts the inner ratchet ciphertext.
    /// Throws `internalError` on either validation failure or unknown
    /// sender — both surfaces are deliberately indistinguishable.
    public func decryptSealed(_ sealed: Data) throws -> SealedReceived {
        guard let handle else { throw CryptoCoreError.invalidArgument }
        var sender = [UInt8](repeating: 0, count: 64)
        var senderLen: UInt = 0
        var msgId = [UInt8](repeating: 0, count: 16)
        var plaintext = [UInt8](repeating: 0, count: max(sealed.count + 256, 1024))
        var plaintextLen: UInt = 0
        var isDuplicate: UInt8 = 0
        var isPrekey: UInt8 = 0
        var rc = sealed.withUnsafeBytes { sealedPtr -> Int32 in
            sender.withUnsafeMutableBufferPointer { sPtr in
                msgId.withUnsafeMutableBufferPointer { mPtr in
                    plaintext.withUnsafeMutableBufferPointer { pPtr in
                        pizzini_store_seal_receive_v2(
                            handle,
                            sealedPtr.bindMemory(to: UInt8.self).baseAddress, UInt(sealed.count),
                            sPtr.baseAddress, UInt(sPtr.count), &senderLen,
                            mPtr.baseAddress,
                            pPtr.baseAddress, UInt(pPtr.count), &plaintextLen,
                            &isDuplicate, &isPrekey
                        )
                    }
                }
            }
        }
        if rc == PIZZINI_ERR_BUFFER_TOO_SMALL {
            // Grow both buffers per the lengths reported on the failed
            // call. The decrypt is idempotent at the libsignal layer
            // *only because the FFI returns INTERNAL before advancing
            // the ratchet on a buffer-too-small*; otherwise we'd have
            // already consumed the prekey. Retrying with bigger buffers
            // is safe.
            sender = [UInt8](repeating: 0, count: Int(senderLen))
            plaintext = [UInt8](repeating: 0, count: Int(plaintextLen))
            rc = sealed.withUnsafeBytes { sealedPtr -> Int32 in
                sender.withUnsafeMutableBufferPointer { sPtr in
                    msgId.withUnsafeMutableBufferPointer { mPtr in
                        plaintext.withUnsafeMutableBufferPointer { pPtr in
                            pizzini_store_seal_receive_v2(
                                handle,
                                sealedPtr.bindMemory(to: UInt8.self).baseAddress, UInt(sealed.count),
                                sPtr.baseAddress, UInt(sPtr.count), &senderLen,
                                mPtr.baseAddress,
                                pPtr.baseAddress, UInt(pPtr.count), &plaintextLen,
                                &isDuplicate, &isPrekey
                            )
                        }
                    }
                }
            }
        }
        if rc == PIZZINI_ERR_RATCHET {
            // The outer sealed-sender layer verified a known contact; only the
            // inner ratchet failed. `sender` holds the verified identity.
            let split = Session.splitPeerReference(Data(sender.prefix(Int(senderLen))))
            throw CryptoCoreError.ratchetFailure(peer: split.identity, device: split.device)
        }
        if rc == PIZZINI_ERR_SESSION_REPLACEMENT {
            // A PreKey message that would replace a session the peer has acknowledged, outside every window that
            // allows it. Nothing was decrypted and nothing changed.
            let split = Session.splitPeerReference(Data(sender.prefix(Int(senderLen))))
            throw CryptoCoreError.sessionReplacement(peer: split.identity, device: split.device)
        }
        try mapRC(rc)
        let split = Session.splitPeerReference(Data(sender.prefix(Int(senderLen))))
        return SealedReceived(
            peer: split.identity,
            device: split.device,
            messageId: Data(msgId),
            plaintext: Data(plaintext.prefix(Int(plaintextLen))),
            isDuplicate: isDuplicate != 0,
            wasPrekey: isPrekey != 0
        )
    }

    /// Inverse of `peerReference`.
    public static func splitPeerReference(_ ref: Data) -> (identity: Data, device: UInt8) {
        if ref.count == 34 { return (Data(ref.prefix(33)), ref[ref.startIndex + 33]) }
        return (ref, 1)
    }

    private func readBlob(
        initialCap: Int = 256,
        _ body: (OpaquePointer, UnsafeMutablePointer<UInt8>, UInt, UnsafeMutablePointer<UInt>) -> Int32
    ) throws -> Data {
        guard let handle else { throw CryptoCoreError.invalidArgument }
        var buf = [UInt8](repeating: 0, count: initialCap)
        var len: UInt = 0
        var rc = buf.withUnsafeMutableBufferPointer { ptr in
            body(handle, ptr.baseAddress!, UInt(ptr.count), &len)
        }
        if rc == PIZZINI_ERR_BUFFER_TOO_SMALL {
            buf = [UInt8](repeating: 0, count: Int(len))
            rc = buf.withUnsafeMutableBufferPointer { ptr in
                body(handle, ptr.baseAddress!, UInt(ptr.count), &len)
            }
        }
        try mapRC(rc)
        return Data(buf.prefix(Int(len)))
    }

    // ─── Group cipher (libsignal Sender Keys) ────────────────────────
    //
    // Wrappers around the four `pizzini_store_*` exports added in
    // slice 1. Caller responsibilities:
    //
    //   1. The `distributionId` is libsignal's per-CHAIN identifier,
    //      not the public group ID. Each rotation = pick a fresh
    //      `UUID()`. Old chains stay in the store so late-arriving
    //      ciphertext still decrypts.
    //   2. `senderIdentity` is the 33-byte identity-public verified
    //      via the sealed-sender unwrap. Passing the wrong identity
    //      surfaces as a generic `internalError` rather than a
    //      specific signature-mismatch error — the FFI error path
    //      collapses libsignal's distinctions to keep the surface
    //      narrow.
    //   3. The plaintext / ciphertext blobs are the bytes that ride
    //      INSIDE the `groupChat = 0x06` / `groupKeyDistribution =
    //      0x07` inner envelopes; the outer sealed-sender wrap is
    //      handled elsewhere.
    //
    // See `crypto-core/tests/group_cipher.rs` for the wire-level
    // round-trip and persistence tests; the Swift-side tests in
    // `swift/Tests/PizziniCryptoCoreTests/PizziniCryptoCoreTests.swift`
    // exercise the same paths through this bridge.

    /// Generate (or recover) the SKDM bytes for our local sender-key
    /// chain at `distributionId`. Calling twice with the same
    /// `distributionId` reuses the existing chain — rotation is
    /// "pick a fresh `UUID` and call again."
    public func senderKeyDistributionCreate(distributionId: UUID) throws -> Data {
        guard let handle else { throw CryptoCoreError.invalidArgument }
        var distBytes = distributionId.distributionIdBytes
        return try readBlob(initialCap: 256) { handle, buf, cap, len in
            distBytes.withUnsafeBufferPointer { distPtr in
                pizzini_store_sender_key_distribution_create(
                    handle,
                    distPtr.baseAddress, UInt(distPtr.count),
                    buf, cap, len,
                )
            }
        }
    }

    /// Process a peer's incoming SKDM. `senderIdentity` is the verified
    /// 33-byte identity-public from the sealed-sender unwrap. Returns
    /// the `UUID` (distribution_id) embedded in the SKDM so the caller
    /// can update its `ChatGroup.memberDistributionIds` in lockstep.
    @discardableResult
    public func senderKeyDistributionProcess(
        senderIdentity senderIdentityPlain: Data,
        senderDevice: UInt8 = 1,
        skdm: Data,
    ) throws -> UUID {
        guard let handle else { throw CryptoCoreError.invalidArgument }
        let senderIdentity = Session.peerReference(identity: senderIdentityPlain, device: senderDevice)
        var distBytes = [UInt8](repeating: 0, count: 16)
        let rc = senderIdentity.withUnsafeBytes { senderPtr -> Int32 in
            skdm.withUnsafeBytes { skdmPtr -> Int32 in
                distBytes.withUnsafeMutableBufferPointer { distPtr in
                    pizzini_store_sender_key_distribution_process(
                        handle,
                        senderPtr.bindMemory(to: UInt8.self).baseAddress,
                        UInt(senderIdentity.count),
                        skdmPtr.bindMemory(to: UInt8.self).baseAddress,
                        UInt(skdm.count),
                        distPtr.baseAddress, UInt(distPtr.count),
                    )
                }
            }
        }
        try mapRC(rc)
        return UUID(distributionIdBytes: distBytes)
    }

    /// Encrypt `plaintext` for the chain identified by `distributionId`.
    /// Caller must have called `senderKeyDistributionCreate(distributionId:)`
    /// first; otherwise libsignal returns `NoSenderKeyState` (mapped to
    /// `internalError`). The output is the `SenderKeyMessage` body of a
    /// `groupChat = 0x06` inner envelope — caller prepends the 16-byte
    /// `groupId` and wraps the result in N pairwise sealed-sender
    /// envelopes for fan-out.
    public func groupEncrypt(distributionId: UUID, plaintext: Data) throws -> Data {
        guard let handle else { throw CryptoCoreError.invalidArgument }
        var distBytes = distributionId.distributionIdBytes
        let initial = max(plaintext.count + 256, 1024)
        return try readBlob(initialCap: initial) { handle, buf, cap, len in
            distBytes.withUnsafeBufferPointer { distPtr in
                plaintext.withUnsafeBytes { ptPtr -> Int32 in
                    pizzini_store_group_encrypt(
                        handle,
                        distPtr.baseAddress, UInt(distPtr.count),
                        ptPtr.bindMemory(to: UInt8.self).baseAddress,
                        UInt(plaintext.count),
                        buf, cap, len,
                    )
                }
            }
        }
    }

    /// Decrypt a `SenderKeyMessage` from `senderIdentity`. The
    /// distribution_id is encoded in the ciphertext header and looked
    /// up against the SKDM previously processed via
    /// `senderKeyDistributionProcess(senderIdentity:skdm:)`. Throws
    /// `internalError` if the chain isn't installed (the host should
    /// trigger an SKDM exchange) or the signature fails.
    public func groupDecrypt(senderIdentity senderIdentityPlain: Data, senderDevice: UInt8 = 1, ciphertext: Data) throws -> Data {
        guard let handle else { throw CryptoCoreError.invalidArgument }
        let senderIdentity = Session.peerReference(identity: senderIdentityPlain, device: senderDevice)
        let initial = max(ciphertext.count + 256, 1024)
        return try readBlob(initialCap: initial) { handle, buf, cap, len in
            senderIdentity.withUnsafeBytes { senderPtr -> Int32 in
                ciphertext.withUnsafeBytes { ctPtr -> Int32 in
                    pizzini_store_group_decrypt(
                        handle,
                        senderPtr.bindMemory(to: UInt8.self).baseAddress,
                        UInt(senderIdentity.count),
                        ctPtr.bindMemory(to: UInt8.self).baseAddress,
                        UInt(ciphertext.count),
                        buf, cap, len,
                    )
                }
            }
        }
    }

    private func mapRC(_ rc: Int32) throws {
        switch rc {
        case PIZZINI_OK: return
        case PIZZINI_ERR_INVALID_ARG: throw CryptoCoreError.invalidArgument
        case PIZZINI_ERR_BUFFER_TOO_SMALL: throw CryptoCoreError.bufferTooSmall(required: 0)
        case PIZZINI_ERR_INTERNAL: throw CryptoCoreError.internalError
        case PIZZINI_ERR_DEVICE_GATE: throw CryptoCoreError.deviceGate
        case PIZZINI_ERR_PAIR_AUTH: throw CryptoCoreError.pairAuth
        case PIZZINI_ERR_PQ_AUTH: throw CryptoCoreError.pqAuth
        case PIZZINI_ERR_PQ_LIST_NEEDS_CERT: throw CryptoCoreError.pqListNeedsCertificate
        case PIZZINI_ERR_PQ_LIST_REFUSED: throw CryptoCoreError.pqListRefused
        case PIZZINI_ERR_LIST_STALE: throw CryptoCoreError.listStale
        case PIZZINI_ERR_LIST_KEY: throw CryptoCoreError.listKeyMismatch
        case PIZZINI_ERR_LIST_FUTURE: throw CryptoCoreError.listCounterTooFar
        case PIZZINI_ERR_BAD_SIGNATURE: throw CryptoCoreError.badSignature
        default: throw CryptoCoreError.unknown(code: rc)
        }
    }
}

private extension UUID {
    /// 16 raw bytes in libsignal's expected order (the `Uuid::from_bytes`
    /// input). Foundation's `UUID.uuid` gives us a `uuid_t` tuple in
    /// the same order, so this is a direct copy.
    var distributionIdBytes: [UInt8] {
        let u = self.uuid
        return [
            u.0, u.1, u.2, u.3, u.4, u.5, u.6, u.7,
            u.8, u.9, u.10, u.11, u.12, u.13, u.14, u.15,
        ]
    }

    init(distributionIdBytes b: [UInt8]) {
        precondition(b.count == 16)
        self.init(uuid: (
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
        ))
    }
}

/// BLAKE3-256 hash. Re-exposed across the FFI bridge because CryptoKit
/// doesn't ship BLAKE3 — and the relay's hashcash verifier hashes the
/// same way, so the iOS challenge derivation MUST match bit-for-bit.
public enum Blake3 {
    public static func hash(_ input: Data) -> Data {
        var out = [UInt8](repeating: 0, count: 32)
        let rc = input.withUnsafeBytes { ptr -> Int32 in
            out.withUnsafeMutableBufferPointer { o in
                pizzini_blake3_hash(
                    ptr.bindMemory(to: UInt8.self).baseAddress,
                    UInt(input.count),
                    o.baseAddress
                )
            }
        }
        precondition(rc == PIZZINI_OK, "pizzini_blake3_hash never fails with valid args")
        return Data(out)
    }
}

/// Symmetric, human-comparable "safety number" derived from two
/// IdentityKey publics. Both peers see the same 60-digit code when
/// no MITM is in their session; substitution of either identity by
/// a network attacker changes the digits.
///
/// Compared out of band (voice call, in person) once after pairing to
/// promote a contact from `addedVia` (medium/low trust) to verified.
/// Derivation lives in the Rust core — see `pizzini_safety_number_derive`
/// for the exact domain-separated BLAKE3 input — so the iOS host
/// cannot disagree with itself across builds, and a future Rust-side
/// change to the SAS format requires a domain-tag bump.
public enum SafetyNumber {
    /// Length of one IdentityKey public in bytes (DJB prefix + 32-byte
    /// point). The derivation FFI rejects any other size, so we
    /// mirror the constant Swift-side to catch caller mistakes
    /// (truncated peer ids, raw 32-byte points) at the call site.
    public static let identityLength = 33
    /// Number of decimal digits in a rendered safety number, before
    /// any formatting / grouping is applied.
    public static let digitCount = 60
    /// Display layout: twelve groups of five digits, single-space
    /// separated. Matches the screen reader rhythm of "five-five-five".
    public static let groupSize = 5

    /// Derives the 60-digit safety number for the pair
    /// `(localIdentity, peerIdentity)`. Order is normalised in the
    /// core; either argument order produces identical output. The
    /// returned string is the grouped display form
    /// (`"XXXXX XXXXX … XXXXX"`, 12 groups of 5).
    public static func derive(localIdentity: Data, peerIdentity: Data) -> String {
        precondition(
            localIdentity.count == identityLength && peerIdentity.count == identityLength,
            "safety number requires 33-byte serialized IdentityKey publics on both sides"
        )
        var out = [UInt8](repeating: 0, count: digitCount)
        let rc: Int32 = localIdentity.withUnsafeBytes { aRaw in
            peerIdentity.withUnsafeBytes { bRaw in
                out.withUnsafeMutableBufferPointer { o in
                    pizzini_safety_number_derive(
                        aRaw.bindMemory(to: UInt8.self).baseAddress,
                        UInt(localIdentity.count),
                        bRaw.bindMemory(to: UInt8.self).baseAddress,
                        UInt(peerIdentity.count),
                        o.baseAddress,
                        UInt(o.count)
                    )
                }
            }
        }
        precondition(
            rc == PIZZINI_OK,
            "pizzini_safety_number_derive never fails when args meet the precondition above"
        )
        let digits = String(decoding: Data(out), as: UTF8.self)
        var formatted = ""
        formatted.reserveCapacity(digitCount + (digitCount / groupSize) - 1)
        var idx = digits.startIndex
        var first = true
        while idx < digits.endIndex {
            if !first { formatted.append(" ") }
            first = false
            let end = digits.index(idx, offsetBy: groupSize)
            formatted.append(contentsOf: digits[idx..<end])
            idx = end
        }
        return formatted
    }

    /// Safety number v2 (docs/PROTOCOL.md 14): the same 60 digits as `derive`, but the hash also takes the post-quantum
    /// fingerprint of each side, so it commits to the post-quantum identity as well. `localFingerprint` belongs to
    /// `localIdentity`, `peerFingerprint` to `peerIdentity` (32 bytes each).
    public static func deriveV2(localIdentity: Data, localFingerprint: Data, peerIdentity: Data, peerFingerprint: Data) -> String {
        precondition(
            localIdentity.count == identityLength && peerIdentity.count == identityLength
                && localFingerprint.count == 32 && peerFingerprint.count == 32,
            "safety number v2 requires 33-byte identities and 32-byte fingerprints"
        )
        var out = [UInt8](repeating: 0, count: digitCount)
        let rc: Int32 = localIdentity.withUnsafeBytes { aRaw in
            localFingerprint.withUnsafeBytes { faRaw in
                peerIdentity.withUnsafeBytes { bRaw in
                    peerFingerprint.withUnsafeBytes { fbRaw in
                        out.withUnsafeMutableBufferPointer { o in
                            pizzini_safety_number_derive_v2(
                                aRaw.bindMemory(to: UInt8.self).baseAddress, UInt(localIdentity.count),
                                faRaw.bindMemory(to: UInt8.self).baseAddress,
                                bRaw.bindMemory(to: UInt8.self).baseAddress, UInt(peerIdentity.count),
                                fbRaw.bindMemory(to: UInt8.self).baseAddress,
                                o.baseAddress, UInt(o.count)
                            )
                        }
                    }
                }
            }
        }
        precondition(rc == PIZZINI_OK, "pizzini_safety_number_derive_v2 never fails when args meet the precondition above")
        return grouped(String(decoding: Data(out), as: UTF8.self))
    }

    private static func grouped(_ digits: String) -> String {
        var formatted = ""
        formatted.reserveCapacity(digitCount + (digitCount / groupSize) - 1)
        var idx = digits.startIndex
        var first = true
        while idx < digits.endIndex {
            if !first { formatted.append(" ") }
            first = false
            let end = digits.index(idx, offsetBy: groupSize)
            formatted.append(contentsOf: digits[idx..<end])
            idx = end
        }
        return formatted
    }
}

/// Raw ML-DSA-65 (FIPS 204) of the Rust core, for the golden vectors against CryptoKit (`MLDSA65`, iOS and macOS 26): the
/// app itself signs and verifies only inside the store. A key is its 32 byte seed, CryptoKit's `seedRepresentation`.
public enum MLDSA65Core {
    public static let seedLength = 32
    public static let publicKeyLength = 1952
    public static let signatureLength = 3309

    public static func publicKey(seed: Data) -> Data? {
        guard seed.count == seedLength else { return nil }
        var out = [UInt8](repeating: 0, count: publicKeyLength)
        let rc = seed.withUnsafeBytes { pizzini_mldsa65_public_key($0.bindMemory(to: UInt8.self).baseAddress, &out) }
        return rc == PIZZINI_OK ? Data(out) : nil
    }

    /// Signature with 32 bytes of caller supplied randomness (all zero is the deterministic variant).
    public static func sign(seed: Data, message: Data, context: Data, randomness: Data) -> Data? {
        guard seed.count == seedLength, randomness.count == 32, context.count <= 255 else { return nil }
        var out = [UInt8](repeating: 0, count: signatureLength)
        let rc = seed.withUnsafeBytes { sp in
            message.withUnsafeBytes { mp in
                context.withUnsafeBytes { cp in
                    randomness.withUnsafeBytes { rp in
                        pizzini_mldsa65_sign(
                            sp.bindMemory(to: UInt8.self).baseAddress,
                            mp.bindMemory(to: UInt8.self).baseAddress, UInt(message.count),
                            cp.bindMemory(to: UInt8.self).baseAddress, UInt(context.count),
                            rp.bindMemory(to: UInt8.self).baseAddress, &out)
                    }
                }
            }
        }
        return rc == PIZZINI_OK ? Data(out) : nil
    }

    public static func verify(publicKey: Data, message: Data, context: Data, signature: Data) -> Bool {
        guard publicKey.count == publicKeyLength, signature.count == signatureLength, context.count <= 255 else { return false }
        var ok: UInt8 = 0
        let rc = publicKey.withUnsafeBytes { kp in
            message.withUnsafeBytes { mp in
                context.withUnsafeBytes { cp in
                    signature.withUnsafeBytes { sp in
                        pizzini_mldsa65_verify(
                            kp.bindMemory(to: UInt8.self).baseAddress,
                            mp.bindMemory(to: UInt8.self).baseAddress, UInt(message.count),
                            cp.bindMemory(to: UInt8.self).baseAddress, UInt(context.count),
                            sp.bindMemory(to: UInt8.self).baseAddress, &ok)
                    }
                }
            }
        }
        return rc == PIZZINI_OK && ok != 0
    }
}

/// The rule of the session replacement guard (docs/PROTOCOL.md 11.8, "Session replacement"). The store applies it to
/// every incoming PreKey message; this is the pure form, exposed so the golden vectors pin the Swift binding against
/// the Rust code.
public enum SessionReplacement {
    public enum Verdict: UInt8, Sendable, Equatable {
        /// Not a PreKey message, or it installs no new active session.
        case notReplacing = 0
        /// A PreKey message and there is no session with that device.
        case noSession = 1
        /// The active session is one we started and the peer has not answered.
        case unacknowledged = 2
        /// We served a bundle to that device and the message uses exactly its pre-keys.
        case servedBundle = 3
        /// The user accepted the held session.
        case userAccepted = 4
        /// Would replace an acknowledged session: refused, the host holds the frame.
        case hold = 5
    }

    public static func decide(
        isPrekey: Bool,
        hasSession: Bool,
        knownByPeer: Bool,
        baseKeyKnown: Bool,
        servedBundle: Bool,
        userAccepted: Bool
    ) -> Verdict? {
        let rc = pizzini_session_replacement_decide(
            isPrekey ? 1 : 0, hasSession ? 1 : 0, knownByPeer ? 1 : 0,
            baseKeyKnown ? 1 : 0, servedBundle ? 1 : 0, userAccepted ? 1 : 0
        )
        return rc < 0 ? nil : Verdict(rawValue: UInt8(rc))
    }
}

/// The pair key ("continuity key") of two accounts, docs/PROTOCOL.md 11.10. The store applies every rule; these are the pure
/// functions underneath, exposed so the golden vectors pin the Swift binding and the bytes against the Rust code.
public enum PairKey {
    public static let tagLength = 32
    public static let confirmLength = 16

    /// HMAC-SHA-256.
    public static func hmac(key: Data, message: Data) -> Data? {
        var out = [UInt8](repeating: 0, count: 32)
        let rc = key.withUnsafeBytes { k in
            message.withUnsafeBytes { m in
                pizzini_pair_hmac_sha256(
                    k.bindMemory(to: UInt8.self).baseAddress, UInt(key.count),
                    m.bindMemory(to: UInt8.self).baseAddress, UInt(message.count), &out
                )
            }
        }
        return rc == PIZZINI_OK ? Data(out) : nil
    }

    /// What an account contributes toward `peerID`: `HMAC(pair root, label || peer id)`.
    public static func contribution(root: Data, peerID: Data) -> Data? {
        guard root.count == 32 else { return nil }
        var out = [UInt8](repeating: 0, count: 32)
        let rc = root.withUnsafeBytes { r in
            peerID.withUnsafeBytes { p in
                pizzini_pair_contribution(
                    r.bindMemory(to: UInt8.self).baseAddress,
                    p.bindMemory(to: UInt8.self).baseAddress, UInt(peerID.count), &out
                )
            }
        }
        return rc == PIZZINI_OK ? Data(out) : nil
    }

    /// `K_pair` from both identities and both contributions.
    public static func deriveKey(ownID: Data, ownContribution: Data, peerID: Data, peerContribution: Data) -> Data? {
        guard ownContribution.count == 32, peerContribution.count == 32 else { return nil }
        var out = [UInt8](repeating: 0, count: 32)
        let rc = ownID.withUnsafeBytes { a in
            ownContribution.withUnsafeBytes { ca in
                peerID.withUnsafeBytes { b in
                    peerContribution.withUnsafeBytes { cb in
                        pizzini_pair_derive_key(
                            a.bindMemory(to: UInt8.self).baseAddress, UInt(ownID.count),
                            ca.bindMemory(to: UInt8.self).baseAddress,
                            b.bindMemory(to: UInt8.self).baseAddress, UInt(peerID.count),
                            cb.bindMemory(to: UInt8.self).baseAddress, &out
                        )
                    }
                }
            }
        }
        return rc == PIZZINI_OK ? Data(out) : nil
    }

    /// The pair key two accounts hold after pairing again in person, from the secret of the shown code.
    public static func repairKey(idA: Data, idB: Data, secret: Data) -> Data? {
        guard secret.count == 32 else { return nil }
        var out = [UInt8](repeating: 0, count: 32)
        let rc = idA.withUnsafeBytes { a in
            idB.withUnsafeBytes { b in
                secret.withUnsafeBytes { s in
                    pizzini_pair_repair_key(
                        a.bindMemory(to: UInt8.self).baseAddress, UInt(idA.count),
                        b.bindMemory(to: UInt8.self).baseAddress, UInt(idB.count),
                        s.bindMemory(to: UInt8.self).baseAddress, &out
                    )
                }
            }
        }
        return rc == PIZZINI_OK ? Data(out) : nil
    }

    /// The 16 byte key confirmation a contribution record carries once its sender holds the key.
    public static func confirm(key: Data, senderID: Data, recipientID: Data) -> Data? {
        guard key.count == 32 else { return nil }
        var out = [UInt8](repeating: 0, count: 16)
        let rc = key.withUnsafeBytes { k in
            senderID.withUnsafeBytes { s in
                recipientID.withUnsafeBytes { r in
                    pizzini_pair_confirm_mac(
                        k.bindMemory(to: UInt8.self).baseAddress,
                        s.bindMemory(to: UInt8.self).baseAddress, UInt(senderID.count),
                        r.bindMemory(to: UInt8.self).baseAddress, UInt(recipientID.count), &out
                    )
                }
            }
        }
        return rc == PIZZINI_OK ? Data(out) : nil
    }

    /// The bytes the initiation tag is computed over. `nil` ids mean "none".
    public static func initTagInput(
        senderID: Data, senderDevice: UInt8, recipientID: Data, recipientDevice: UInt8,
        preKeyID: UInt32?, signedPreKeyID: UInt32, kyberPreKeyID: UInt32?, kyberCiphertext: Data, baseKey: Data
    ) -> Data? {
        var out = [UInt8](repeating: 0, count: 2048)
        var len: UInt = 0
        let rc = senderID.withUnsafeBytes { s in
            recipientID.withUnsafeBytes { r in
                kyberCiphertext.withUnsafeBytes { ct in
                    baseKey.withUnsafeBytes { b in
                        pizzini_pair_init_tag_input(
                            s.bindMemory(to: UInt8.self).baseAddress, UInt(senderID.count), senderDevice,
                            r.bindMemory(to: UInt8.self).baseAddress, UInt(recipientID.count), recipientDevice,
                            preKeyID.map(Int64.init) ?? -1, signedPreKeyID, kyberPreKeyID.map(Int64.init) ?? -1,
                            ct.bindMemory(to: UInt8.self).baseAddress, UInt(kyberCiphertext.count),
                            b.bindMemory(to: UInt8.self).baseAddress, UInt(baseKey.count),
                            &out, UInt(out.count), &len
                        )
                    }
                }
            }
        }
        return rc == PIZZINI_OK ? Data(out.prefix(Int(len))) : nil
    }

    /// `HMAC(K, label || bundle)`: the tag a bundle carries toward a contact that holds the pair key.
    public static func bundleTag(key: Data, bundle: Data) -> Data? {
        guard key.count == 32 else { return nil }
        var out = [UInt8](repeating: 0, count: 32)
        let rc = key.withUnsafeBytes { k in
            bundle.withUnsafeBytes { b in
                pizzini_pair_bundle_tag(k.bindMemory(to: UInt8.self).baseAddress, b.bindMemory(to: UInt8.self).baseAddress, UInt(bundle.count), &out)
            }
        }
        return rc == PIZZINI_OK ? Data(out) : nil
    }

    /// The tail records of a padded plaintext (after the real bytes), re-encoded flat: `u8 mask || [u16 len || list] ||
    /// [u16 len || contribution body] || [32 tag] || [32 root] || [33 contact || 32 repair key]`, each part present when its
    /// bit is set (1 list, 2 contribution, 4 tag, 8 root, 16 repair).
    public static func decodeTail(_ tail: Data) -> Data? {
        var out = [UInt8](repeating: 0, count: 4096)
        var len: UInt = 0
        let rc = tail.withUnsafeBytes { t in
            pizzini_pair_tail_decode(t.bindMemory(to: UInt8.self).baseAddress ?? UnsafePointer(bitPattern: 1), UInt(tail.count), &out, UInt(out.count), &len)
        }
        return rc == PIZZINI_OK ? Data(out.prefix(Int(len))) : nil
    }

    /// Tail records in wire order (list, contribution, root, tag), each only when given.
    public static func encodeTail(list: Data?, contribution: Data?, root: Data?, repair: Data? = nil, tag: Data?) -> Data? {
        var out = [UInt8](repeating: 0, count: 4096)
        var len: UInt = 0
        func ptr(_ d: Data?, _ body: (UnsafePointer<UInt8>?, UInt) -> Int32) -> Int32 {
            guard let d else { return body(nil, 0) }
            return d.withUnsafeBytes { body($0.bindMemory(to: UInt8.self).baseAddress ?? UnsafePointer(bitPattern: 1), UInt(d.count)) }
        }
        let rc = ptr(list) { lp, ll in
            ptr(contribution) { cp, cl in
                ptr(root) { rp, _ in
                    ptr(repair) { kp, _ in
                        ptr(tag) { tp, _ in
                            pizzini_pair_tail_encode(lp, ll, cp, cl, rp, tp, kp, &out, UInt(out.count), &len)
                        }
                    }
                }
            }
        }
        return rc == PIZZINI_OK ? Data(out.prefix(Int(len))) : nil
    }

    /// Must a PreKey message carry a valid initiation tag?
    public static func tagRequired(pairEnforced: Bool, isPrekey: Bool, installsSession: Bool) -> Bool? {
        let rc = pizzini_pair_tag_required(pairEnforced ? 1 : 0, isPrekey ? 1 : 0, installsSession ? 1 : 0)
        return rc < 0 ? nil : rc == 1
    }
}

/// BLAKE3 hashcash prover — used for first-contact BUNDLE_REQUEST anti-DoS.
///
/// The relay's challenge is the v2 layout
/// `BLAKE3(tag || len(to) || to || len(from) || from || floor(unix_time / 3600))`
/// (see `ChatStore.hashcashChallenge`), so a proof only counts for the
/// requester that computed it. Caller derives that, hands it to `compute`,
/// gets a u64 nonce that satisfies the `defaultBits` difficulty target. At
/// 22 bits that is about 4.2 million BLAKE3 evaluations on average; the
/// wall-clock time on a phone is not measured here.
///
/// **MUST stay in sync with the relay's `HASHCASH_BITS` constant in
/// `relay/src/main.rs` and the Rust crate's `HASHCASH_DEFAULT_BITS` in
/// `crypto-core/src/hashcash.rs`.** A drift here (e.g. iOS at 18 while
/// the relay enforces 22) causes every iOS
/// BUNDLE_REQUEST to be rejected by the relay with `invalid hashcash`
/// and no peer can ever complete the PreKey handshake. The pairing UI
/// stalls indefinitely on "Waiting for handshake".
public enum Hashcash {
    public static let defaultBits: UInt32 = 22

    public static func compute(challenge: Data, bits: UInt32 = defaultBits) -> UInt64 {
        var nonce: UInt64 = 0
        let rc = challenge.withUnsafeBytes { ptr -> Int32 in
            pizzini_hashcash_compute(
                ptr.bindMemory(to: UInt8.self).baseAddress,
                UInt(challenge.count),
                bits,
                &nonce
            )
        }
        precondition(rc == PIZZINI_OK, "hashcash_compute should never fail with valid args")
        return nonce
    }
}

/// Argon2id KDF — used by the SQLCipher storage layer to stretch a
/// Secure-Enclave-unwrapped seed into the database key. Implemented
/// in `crypto-core/src/lib.rs` (Rust, RustCrypto's `argon2` crate)
/// and exposed across the FFI rather than re-implemented Swift-side:
/// CryptoKit doesn't ship Argon2 and the only pure-Swift options
/// (CryptoSwift) are an order of magnitude slower than RustCrypto.
public enum Argon2id {
    /// Parameter set passed to Argon2id. Stored alongside the database
    /// so we can bump the cost on newer hardware without breaking
    /// existing installs (the meta row persists what the current
    /// database was keyed with; a future migration can re-derive
    /// under stronger params and re-key with `PRAGMA rekey`).
    public struct Params: Sendable, Equatable {
        /// Memory cost in KiB.
        public let memoryKiB: UInt32
        /// Time / iteration cost.
        public let timeIterations: UInt32
        /// Degree of parallelism.
        public let parallelism: UInt32

        public init(memoryKiB: UInt32, timeIterations: UInt32, parallelism: UInt32) {
            self.memoryKiB = memoryKiB
            self.timeIterations = timeIterations
            self.parallelism = parallelism
        }

        /// Production parameters — OWASP 2025 mobile-app
        /// recommendation. ~250 ms on iPhone 12 / ~80 ms on iPhone
        /// 15 Pro. Paid once per cold launch when the database
        /// opens.
        public static let production = Params(
            memoryKiB: 64 * 1024,
            timeIterations: 3,
            parallelism: 1,
        )
    }

    /// Derive `outputLength` bytes from `passphrase` + `salt` under
    /// `params`. Throws on FFI errors (bad parameters, salt too short,
    /// etc). The successful path is the common case and writes a
    /// fresh deterministic key.
    public static func derive(
        passphrase: Data,
        salt: Data,
        params: Params,
        outputLength: Int = 32,
    ) throws -> Data {
        var out = [UInt8](repeating: 0, count: outputLength)
        let rc: Int32 = salt.withUnsafeBytes { saltPtr in
            passphrase.withUnsafeBytes { passPtr in
                out.withUnsafeMutableBufferPointer { outBuf in
                    pizzini_argon2id_derive(
                        saltPtr.bindMemory(to: UInt8.self).baseAddress,
                        UInt(salt.count),
                        passPtr.bindMemory(to: UInt8.self).baseAddress,
                        UInt(passphrase.count),
                        params.memoryKiB,
                        params.timeIterations,
                        params.parallelism,
                        outBuf.baseAddress,
                        UInt(outputLength),
                    )
                }
            }
        }
        switch rc {
        case PIZZINI_OK:
            return Data(out)
        case PIZZINI_ERR_INVALID_ARG:
            throw CryptoCoreError.invalidArgument
        case PIZZINI_ERR_INTERNAL:
            throw CryptoCoreError.internalError
        default:
            throw CryptoCoreError.unknown(code: rc)
        }
    }
}

public enum CryptoCoreError: Error, Sendable, Equatable {
    case invalidArgument
    case bufferTooSmall(required: Int)
    case internalError
    /// `decryptSealed`: the sealed-sender layer verified `peer` (a known
    /// contact) but the inner ratchet message could not be decrypted. The only
    /// case in which the host may start a session refresh.
    case ratchetFailure(peer: Data, device: UInt8)
    /// `decryptSealed`: the envelope came from a known contact but the device
    /// gate refused it (device not in the contact's list, or no valid proof by
    /// the listed device key). Nothing was decrypted. The newest list may still
    /// be on its way: hold the sealed bytes briefly and try again after a list.
    case deviceGate
    /// `decryptSealed`: the envelope verified as coming from a known contact device and is a PreKey message that would
    /// replace a session the peer has acknowledged, with no window that allows it (docs/PROTOCOL.md 11.8, "Session
    /// replacement"). Nothing was decrypted and no state changed: hold the sealed bytes, tell the user, and call
    /// `acceptSessionReplacement` if the user agrees.
    case sessionReplacement(peer: Data, device: UInt8)
    /// `initiateSession`: the bundle comes from a contact that proved it holds the pair key (docs/PROTOCOL.md 11.10) and
    /// carries no valid bundle tag. Nothing changed. Do not retry: the contact lost its pair key (a reinstall, an old
    /// backup) and must be paired again by QR, or someone else is serving bundles in its name.
    case pairAuth
    /// `initiateSession`: the contact's fingerprint is pinned (a card, or the first certificate it showed) and the bundle carries
    /// no valid post-quantum identity proof (docs/PROTOCOL.md 11.11). Nothing changed. Do not retry: the contact lost or replaced
    /// its post-quantum key, or someone holds its identity key without it. Only its card, scanned again in person, helps.
    case pqAuth
    /// `stagePQDeviceList`: the owner's certificate is not known yet; the object is kept (`takePendingPQList`).
    case pqListNeedsCertificate
    /// `stagePQDeviceList`: the attestation does not verify (binding, signature, pinned `Q_list`, device set).
    case pqListRefused
    /// `applyDeviceList`: not newer than the list already accepted.
    case listStale
    /// `applyDeviceList`: signed by a list key other than the pinned one.
    case listKeyMismatch
    /// `applyDeviceList`: the counter is more than two days ahead of this clock.
    case listCounterTooFar
    /// A signature did not verify.
    case badSignature
    case unknown(code: Int32)
}


/// Holds the closure of an external `Q_dev` key for the C callback.
final class PQSignerBox: @unchecked Sendable {
    let sign: @Sendable (Data, Data) -> Data?
    init(_ sign: @escaping @Sendable (Data, Data) -> Data?) { self.sign = sign }
}

private let pqSignCallback: @convention(c) (UnsafeMutableRawPointer?, UnsafePointer<UInt8>?, UInt, UnsafePointer<UInt8>?, UInt, UnsafeMutablePointer<UInt8>?, UInt) -> Int = { user, message, messageLen, context, contextLen, out, cap in
    guard let user, let message, let context, let out else { return -1 }
    let box = Unmanaged<PQSignerBox>.fromOpaque(user).takeUnretainedValue()
    let msg = Data(bytes: message, count: Int(messageLen))
    let ctx = Data(bytes: context, count: Int(contextLen))
    guard let sig = box.sign(msg, ctx), sig.count <= Int(cap) else { return -1 }
    sig.copyBytes(to: out, count: sig.count)
    return sig.count
}
