import Foundation
import PizziniCryptoCore

/// The signed device list of one account (docs/PROTOCOL.md 11.9,
/// docs/DEVICES-AND-BACKUP.md section 3), format version 2.
///
/// ```
/// body   = u8 version(2) || u32 counter || [33] list_pub || u8 n
///          || n x (u8 device_id || u64 added_at || [33] device_pub)
/// signed = body || u16blob identity_sig(64) || u16blob list_sig(64)
/// identity_sig = XEd25519 by the account identity key over
///                u16_be(len(tag)) || "pizzini.device-list.v2.identity" || body
/// list_sig     = XEd25519 by the account LIST key (held by device 1 only) over
///                u16_be(len(tag)) || "pizzini.device-list.v2.list" || body
/// ```
///
/// `added_at` is unix seconds, the counter is `max(last + 1, unix seconds)`.
/// The receiver rules (pinned list key, counter) are enforced by the crypto
/// core (`Session.applyDeviceList`); `DeviceListPolicy` is the host's part.
nonisolated struct DeviceList: Equatable, Sendable {
    struct Entry: Equatable, Sendable {
        let id: UInt8
        let addedAt: UInt64
        /// The device's own public key (33 bytes).
        let devicePub: Data
    }

    static let version: UInt8 = 2
    static let maxDevices = Int(Session.maxDevices)
    static let identityTag = Data("pizzini.device-list.v2.identity".utf8)
    static let listTag = Data("pizzini.device-list.v2.list".utf8)
    static let signatureLength = 64
    static let keyLength = 33
    /// Leading byte of every public key in the list (the Curve25519 key type of the core).
    static let keyType: UInt8 = 5
    private static let headerLength = 6 + keyLength
    private static let entryLength = 9 + keyLength

    let counter: UInt32
    /// The account's list public key, pinned by every receiver on first use.
    let listPub: Data
    let devices: [Entry]

    var deviceIDs: [UInt8] { devices.map(\.id) }
    func contains(_ id: UInt8) -> Bool { devices.contains { $0.id == id } }
    func devicePub(of id: UInt8) -> Data? { devices.first { $0.id == id }?.devicePub }

    /// The unsigned bytes. Entries are written in ascending device id, so one
    /// logical list has one encoding (and one signature input).
    func encode() -> Data {
        var d = Data()
        d.append(Self.version)
        d.append(contentsOf: counter.bigEndianBytes)
        d.append(listPub)
        d.append(UInt8(devices.count))
        for e in devices.sorted(by: { $0.id < $1.id }) {
            d.append(e.id)
            d.append(contentsOf: e.addedAt.bigEndianBytes)
            d.append(e.devicePub)
        }
        return d
    }

    /// Strict decoder: exact length, version 2, 1 to 5 entries, device ids in
    /// 1...5, strictly ascending (hence unique), device 1 present, every key 33 bytes.
    static func decode(_ bytes: Data) -> DeviceList? {
        let b = [UInt8](bytes)
        guard b.count >= headerLength, b[0] == version else { return nil }
        let counter = (UInt32(b[1]) << 24) | (UInt32(b[2]) << 16) | (UInt32(b[3]) << 8) | UInt32(b[4])
        let listPub = Data(b[5..<(5 + keyLength)])
        // Key type byte 0x05, as the core's key parser demands; length alone let other types through.
        guard listPub[listPub.startIndex] == keyType else { return nil }
        let n = Int(b[5 + keyLength])
        guard n >= 1, n <= maxDevices, b.count == headerLength + n * entryLength else { return nil }
        var entries: [Entry] = []
        var previous: UInt8 = 0
        for i in 0..<n {
            let o = headerLength + i * entryLength
            let id = b[o]
            guard id >= 1, id <= UInt8(maxDevices), id > previous else { return nil }
            previous = id
            var at: UInt64 = 0
            for j in 1...8 { at = (at << 8) | UInt64(b[o + j]) }
            guard b[o + 9] == keyType else { return nil }
            entries.append(Entry(id: id, addedAt: at, devicePub: Data(b[(o + 9)..<(o + 9 + keyLength)])))
        }
        // Device 1 is the primary and the only one that publishes lists; a list
        // without it names no one who could have signed the next one.
        guard entries.first?.id == 1 else { return nil }
        return DeviceList(counter: counter, listPub: listPub, devices: entries)
    }

    /// Bytes both signatures cover (the tag is prepended by the signer).
    var signedPayload: Data { encode() }

    /// Length of the encoded body for `n` entries.
    static func bodyLength(entries n: Int) -> Int { headerLength + n * entryLength }
}

/// A device list together with the identity's and the list key's signatures.
nonisolated struct SignedDeviceList: Equatable, Sendable {
    let list: DeviceList
    let identitySignature: Data
    let listSignature: Data

    /// Wire form: the list, then two `u16blob` signatures.
    func encode() -> Data {
        var d = list.encode()
        d.append(contentsOf: UInt16(identitySignature.count).bigEndianBytes)
        d.append(identitySignature)
        d.append(contentsOf: UInt16(listSignature.count).bigEndianBytes)
        d.append(listSignature)
        return d
    }

    /// Strict: nothing after the second signature, both exactly 64 bytes.
    static func decode(_ bytes: Data) -> SignedDeviceList? {
        let b = [UInt8](bytes)
        guard b.count >= 6 + DeviceList.keyLength else { return nil }
        let n = Int(b[5 + DeviceList.keyLength])
        guard n >= 1, n <= DeviceList.maxDevices else { return nil }
        let bodyLength = DeviceList.bodyLength(entries: n)
        let sigs = 2 + DeviceList.signatureLength
        guard b.count == bodyLength + 2 * sigs else { return nil }
        func sigLen(at o: Int) -> Int { (Int(b[o]) << 8) | Int(b[o + 1]) }
        guard sigLen(at: bodyLength) == DeviceList.signatureLength,
              sigLen(at: bodyLength + sigs) == DeviceList.signatureLength,
              let list = DeviceList.decode(Data(b[0..<bodyLength])) else { return nil }
        return SignedDeviceList(
            list: list,
            identitySignature: Data(b[(bodyLength + 2)..<(bodyLength + sigs)]),
            listSignature: Data(b[(bodyLength + sigs + 2)...]),
        )
    }

    /// Sign with device 1 of `session`: identity key and list key. Fails on a
    /// device without the list key and when device 1 is not this device's key.
    static func sign(counter: UInt32, entries: [DeviceList.Entry], with session: Session) throws -> SignedDeviceList {
        let wire = try session.signDeviceList(
            counter: counter,
            entries: entries.map { .init(id: $0.id, addedAt: $0.addedAt, devicePublic: $0.devicePub) },
        )
        guard let signed = decode(wire) else { throw CryptoCoreError.internalError }
        return signed
    }

    /// True iff both signatures verify: the identity's, and the list key's under
    /// the list key the list itself names. (Whether that is the PINNED list key
    /// is decided by `Session.applyDeviceList`.)
    func verify(identity: Data) -> Bool {
        guard identitySignature.count == DeviceList.signatureLength, listSignature.count == DeviceList.signatureLength else { return false }
        let body = list.signedPayload
        let identityOK = (try? Session.verifyIdentitySignature(
            identityPub: identity, message: body, signature: identitySignature, contextTag: DeviceList.identityTag,
        )) ?? false
        let listOK = (try? Session.verifyIdentitySignature(
            identityPub: list.listPub, message: body, signature: listSignature, contextTag: DeviceList.listTag,
        )) ?? false
        return identityOK && listOK
    }
}

// MARK: - Receiver rules

/// What a receiver does with a device list that arrived in a `deviceList`
/// envelope. Pure: what the crypto core would answer is injected, so the rules
/// are testable with and without real keys.
nonisolated enum DeviceListPolicy {
    enum Decision: Equatable {
        /// Newer than what we hold, valid, under the pinned list key: store it
        /// (the crypto core already follows it).
        case accept
        /// Valid but not newer (replay or reordering): ignore silently.
        case ignoreStale
        /// Our own list from device 1 that no longer names this device with
        /// this device's key: the device was removed and wipes itself.
        case removedFromAccount
        /// Our own newer list, adopted by the primary, does not name the primary's current key
        /// (a restored primary has a new one): the primary is never removed by a list; it
        /// publishes its key into the newest list.
        case primaryKeyNotListed
        case reject(Reason)
    }

    enum Reason: String, Equatable {
        case badSignature
        /// Only device 1 (the primary) publishes a list, for any account.
        case notFromPrimary
        /// The envelope carrying the list came from a device the sender's
        /// newest list does not name.
        case senderDeviceNotListed
        /// Signed under a list key other than the one pinned for the account.
        case listKeyChanged
        /// Counter more than two days ahead of our clock.
        case counterTooFar
        case malformed
    }

    /// What `Session.applyDeviceList` answered.
    enum CoreAnswer: Equatable {
        case applied, stale, listKeyMismatch, badSignature, counterTooFar, invalid

        init(_ error: Error?) {
            guard let error else { self = .applied; return }
            switch error as? CryptoCoreError {
            case .listStale?: self = .stale
            case .listKeyMismatch?: self = .listKeyMismatch
            case .badSignature?: self = .badSignature
            case .listCounterTooFar?: self = .counterTooFar
            default: self = .invalid
            }
        }
    }

    /// Decide on `incoming`.
    /// - `owner`: the identity the list claims to describe. The list does not
    ///   name its owner on the wire, so this is the verified sealed-sender
    ///   identity of the envelope.
    /// - `hasList`/`currentDevices`: the newest list already held for `owner`
    ///   (none: the contact is treated as a single-device peer).
    /// - `ownIdentity`/`ownDevice`/`ownDeviceKey`: this install.
    /// - `senderDevice`: device of the envelope's sender (proven by its key).
    /// - `core`: asks the crypto core to verify and adopt the list (only called
    ///   once every host rule passed, and it changes the core's state).
    static func decide(
        incoming: SignedDeviceList,
        owner: Data,
        senderDevice: UInt8,
        hasList: Bool,
        currentDevices: [UInt8],
        ownIdentity: Data,
        ownDevice: UInt8,
        ownDeviceKey: Data,
        core: (SignedDeviceList) -> CoreAnswer,
    ) -> Decision {
        // The envelope's sender is the owner by construction (we never take an
        // owner from the payload). The device must be one the owner's current
        // list names (a contact without a list is device 1).
        guard currentDevices.contains(senderDevice) || (!hasList && senderDevice == 1) else {
            return .reject(.senderDeviceNotListed)
        }
        let isOwnAccount = owner == ownIdentity
        // Only device 1 publishes lists. The one exception: the primary of the account itself learns
        // the newest own list from a linked device (a restored primary, whose backup is behind). The
        // list is signed by the list key only the primary holds, so who forwards it does not matter.
        if senderDevice != 1, !(isOwnAccount && ownDevice == 1) { return .reject(.notFromPrimary) }
        switch core(incoming) {
        case .applied: break
        case .stale: return .ignoreStale
        case .listKeyMismatch: return .reject(.listKeyChanged)
        case .badSignature: return .reject(.badSignature)
        case .counterTooFar: return .reject(.counterTooFar)
        case .invalid: return .reject(.malformed)
        }
        if isOwnAccount, incoming.list.devicePub(of: ownDevice) != ownDeviceKey {
            return ownDevice == 1 ? .primaryKeyNotListed : .removedFromAccount
        }
        return .accept
    }
}

// MARK: - Transitions

/// The difference between the list a device held for an identity and the list it just accepted
/// (`ChatStore.applyAcceptedDeviceList`). Pure, so the shared Rust client core replays it from golden vectors.
nonisolated enum DeviceListTransition {
    struct Result: Equatable, Sendable {
        /// Devices whose session, channel and chains go: removed, or rekeyed (which counts as remove plus add).
        var removed: [UInt8]
        /// Devices a channel is set up to: added, or rekeyed.
        var added: [UInt8]
        /// Ids that stay but carry a different key now (never device 1).
        var rekeyed: [UInt8]
    }

    /// A device id that stays but whose key changed is a different device: treated as the old one removed and a new one
    /// added. Device 1 is left alone: it changes its key when it is restored or transferred, and that is repaired by the
    /// session refresh, not by forgetting the contact's primary. `before` nil: no list was held, the identity was device 1 only.
    static func compute(before: [DeviceList.Entry]?, after: DeviceList) -> Result {
        let beforeIDs = Set(before.map { $0.map(\.id) } ?? [1])
        let afterIDs = Set(after.deviceIDs)
        let rekeyed = Set((before ?? []).compactMap { e -> UInt8? in
            guard e.id != 1, afterIDs.contains(e.id), after.devicePub(of: e.id) != e.devicePub else { return nil }
            return e.id
        })
        return Result(
            removed: beforeIDs.subtracting(afterIDs).union(rekeyed).sorted(),
            added: afterIDs.subtracting(beforeIDs).union(rekeyed).sorted(),
            rekeyed: rekeyed.sorted(),
        )
    }

    /// The entries of our next list: what `current` names, with device 1 always carrying THIS device's current key (a
    /// restored or transferred primary has a new one), minus `removing` (device 1 is never removed). `current` nil: only
    /// device 1, added `now`.
    static func ownEntries(current: [DeviceList.Entry]?, removing: Set<UInt8>, deviceKey: Data, now: UInt64) -> [DeviceList.Entry] {
        let list = current ?? [.init(id: 1, addedAt: now, devicePub: deviceKey)]
        return list
            .filter { !removing.contains($0.id) || $0.id == 1 }
            .map { $0.id == 1 ? .init(id: 1, addedAt: $0.addedAt, devicePub: deviceKey) : $0 }
    }
}

// MARK: - Byte helpers

private extension FixedWidthInteger {
    nonisolated var bigEndianBytes: [UInt8] {
        withUnsafeBytes(of: self.bigEndian) { Array($0) }
    }
}
