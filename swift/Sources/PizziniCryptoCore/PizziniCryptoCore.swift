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
        guard let handle else { throw CryptoCoreError.invalidArgument }
        let ref = Session.peerReference(identity: peerIdentity, device: device ?? 1, forceQualified: device != nil && device != 1)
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

/// BLAKE3 hashcash prover — used for first-contact BUNDLE_REQUEST anti-DoS.
///
/// The relay's challenge layout is
/// `BLAKE3(recipient_peer_id || floor(unix_time / 3600))`. Caller derives
/// that, hands it to `compute`, gets a u64 nonce that satisfies the
/// `defaultBits` difficulty target. Cost ~16s on a modern phone at 22
/// bits.
///
/// **MUST stay in sync with the relay's `HASHCASH_BITS` constant in
/// `relay/src/main.rs` and the Rust crate's `HASHCASH_DEFAULT_BITS` in
/// `crypto-core/src/hashcash.rs`.** A drift here (e.g. iOS at 18 while
/// the relay enforces 22, the bump) causes every iOS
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
