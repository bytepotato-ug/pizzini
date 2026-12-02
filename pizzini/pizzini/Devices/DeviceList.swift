import Foundation
import PizziniCryptoCore

/// The signed device list of one account (docs/PROTOCOL.md 11.9,
/// docs/DEVICES-AND-BACKUP.md section 3).
///
/// ```
/// list   = u8 version(1) || u32 counter || u8 n || n x (u8 device_id || u64 added_at)
/// signed = list || u16blob signature(64)
/// signature = XEd25519 by the account identity key over
///             u16_be(22) || "pizzini.device-list.v1" || list
/// ```
///
/// `added_at` is unix seconds. The receiver rules live in
/// `DeviceListPolicy`; this type is only the format.
nonisolated struct DeviceList: Equatable, Sendable {
    struct Entry: Equatable, Sendable {
        let id: UInt8
        let addedAt: UInt64
    }

    static let version: UInt8 = 1
    static let maxDevices = Int(Session.maxDevices)
    static let signatureTag = Data("pizzini.device-list.v1".utf8)
    static let signatureLength = 64

    let counter: UInt32
    let devices: [Entry]

    var deviceIDs: [UInt8] { devices.map(\.id) }
    func contains(_ id: UInt8) -> Bool { devices.contains { $0.id == id } }

    /// The list every account without linked devices implicitly has.
    static func primaryOnly(counter: UInt32 = 0, addedAt: UInt64 = 0) -> DeviceList {
        DeviceList(counter: counter, devices: [Entry(id: 1, addedAt: addedAt)])
    }

    /// The unsigned bytes. Entries are written in ascending device id, so one
    /// logical list has one encoding (and one signature input).
    func encode() -> Data {
        var d = Data()
        d.append(Self.version)
        d.append(contentsOf: counter.bigEndianBytes)
        d.append(UInt8(devices.count))
        for e in devices.sorted(by: { $0.id < $1.id }) {
            d.append(e.id)
            d.append(contentsOf: e.addedAt.bigEndianBytes)
        }
        return d
    }

    /// Strict decoder: exact length, version 1, 1 to 5 entries, device ids in
    /// 1...5, strictly ascending (hence unique), and device 1 present.
    static func decode(_ bytes: Data) -> DeviceList? {
        let b = [UInt8](bytes)
        guard b.count >= 6, b[0] == version else { return nil }
        let counter = (UInt32(b[1]) << 24) | (UInt32(b[2]) << 16) | (UInt32(b[3]) << 8) | UInt32(b[4])
        let n = Int(b[5])
        guard n >= 1, n <= maxDevices, b.count == 6 + n * 9 else { return nil }
        var entries: [Entry] = []
        var previous: UInt8 = 0
        for i in 0..<n {
            let o = 6 + i * 9
            let id = b[o]
            guard id >= 1, id <= UInt8(maxDevices), id > previous else { return nil }
            previous = id
            var at: UInt64 = 0
            for j in 1...8 { at = (at << 8) | UInt64(b[o + j]) }
            entries.append(Entry(id: id, addedAt: at))
        }
        // Device 1 is the primary and the only one that publishes lists; a list
        // without it names no one who could have signed the next one.
        guard entries.first?.id == 1 else { return nil }
        return DeviceList(counter: counter, devices: entries)
    }

    /// Bytes the signature covers (the tag is prepended by the FFI).
    var signedPayload: Data { encode() }
}

/// A device list together with the identity's signature over it.
nonisolated struct SignedDeviceList: Equatable, Sendable {
    let list: DeviceList
    let signature: Data

    /// Wire form: the list, then `u16blob signature`.
    func encode() -> Data {
        var d = list.encode()
        d.append(contentsOf: UInt16(signature.count).bigEndianBytes)
        d.append(signature)
        return d
    }

    /// Strict: nothing after the signature, signature exactly 64 bytes.
    static func decode(_ bytes: Data) -> SignedDeviceList? {
        let b = [UInt8](bytes)
        guard b.count >= 6 else { return nil }
        let n = Int(b[5])
        guard n >= 1, n <= DeviceList.maxDevices else { return nil }
        let listLength = 6 + n * 9
        guard b.count == listLength + 2 + DeviceList.signatureLength else { return nil }
        let sigLen = (Int(b[listLength]) << 8) | Int(b[listLength + 1])
        guard sigLen == DeviceList.signatureLength else { return nil }
        guard let list = DeviceList.decode(Data(b[0..<listLength])) else { return nil }
        return SignedDeviceList(list: list, signature: Data(b[(listLength + 2)...]))
    }

    /// Sign `list` with the identity key held by `session`.
    static func sign(_ list: DeviceList, with session: Session) throws -> SignedDeviceList {
        let sig = try session.identitySign(list.signedPayload, contextTag: DeviceList.signatureTag)
        return SignedDeviceList(list: list, signature: sig)
    }

    /// True iff `signature` is the identity's XEd25519 signature over the list.
    func verify(identity: Data) -> Bool {
        guard signature.count == DeviceList.signatureLength else { return false }
        return (try? Session.verifyIdentitySignature(
            identityPub: identity,
            message: list.signedPayload,
            signature: signature,
            contextTag: DeviceList.signatureTag,
        )) ?? false
    }
}

// MARK: - Receiver rules

/// What a receiver does with a device list that arrived in a `deviceList`
/// envelope. Pure: the signature check is injected so the rules are testable
/// with and without real keys.
nonisolated enum DeviceListPolicy {
    enum Decision: Equatable {
        /// Newer than what we hold, valid: store it and update the gate.
        case accept
        /// Valid but not newer (replay or reordering): ignore silently.
        case ignoreStale
        /// Our own list from device 1 that no longer names this device: the
        /// device was removed and wipes itself.
        case removedFromAccount
        case reject(Reason)
    }

    enum Reason: String, Equatable {
        /// The list does not belong to the sender: only an identity may
        /// publish its own list, and only as itself.
        case notFromOwner
        case badSignature
        /// Only device 1 (the primary) publishes a list, for any account.
        case notFromPrimary
        /// The envelope carrying the list came from a device the sender's
        /// newest list does not name.
        case senderDeviceNotListed
    }

    /// Decide on `incoming`.
    /// - `owner`: the identity the list claims to describe. The list does not
    ///   name its owner on the wire, so this is the verified sealed-sender
    ///   identity of the envelope.
    /// - `currentCounter`: counter of the newest list already held for `owner`
    ///   (nil: none, the contact is treated as a single-device peer).
    /// - `ownIdentity`/`ownDevice`: this install.
    /// - `senderDevice`: device of the envelope's sender.
    static func decide(
        incoming: SignedDeviceList,
        owner: Data,
        senderDevice: UInt8,
        currentCounter: UInt32?,
        currentDevices: [UInt8],
        ownIdentity: Data,
        ownDevice: UInt8,
        verify: (SignedDeviceList, Data) -> Bool,
    ) -> Decision {
        // The envelope's sender is the owner by construction (we never take an
        // owner from the payload). The device must be one the owner's current
        // list names (a contact without a list is device 1).
        guard currentDevices.contains(senderDevice) || (currentCounter == nil && senderDevice == 1) else {
            return .reject(.senderDeviceNotListed)
        }
        let isOwnAccount = owner == ownIdentity
        if senderDevice != 1 { return .reject(.notFromPrimary) }
        guard verify(incoming, owner) else { return .reject(.badSignature) }
        if let current = currentCounter, incoming.list.counter <= current { return .ignoreStale }
        if isOwnAccount, !incoming.list.contains(ownDevice) { return .removedFromAccount }
        return .accept
    }
}

// MARK: - Byte helpers

private extension FixedWidthInteger {
    nonisolated var bigEndianBytes: [UInt8] {
        withUnsafeBytes(of: self.bigEndian) { Array($0) }
    }
}
