import Foundation
import PizziniCryptoCore

/// `accountSync` (inner kind `0x16`, docs/PROTOCOL.md 11.9): what the user does to
/// an account level object on one device (a chat, a contact, a group invitation, a
/// privacy setting), delivered to our other devices so they hold the same state.
///
/// ```
/// u8   version        1
/// u8   type           see `AccountSync.Change`
/// u64  stamp          unix milliseconds on the sending device, when the change was made
/// ...  body           by type, exact length, nothing after it
/// ```
///
/// A receiver applies a change only from one of our own listed devices (the same
/// gate as `sentTranscript`), idempotently, and never answers with a change of
/// its own, so two devices cannot echo each other. Changes that replace a value
/// (a contact's name, a setting, a block) are last-writer-wins by `stamp`, kept
/// per object; the others (clear a chat, remove a message, a decision about a
/// group invitation) cannot be undone by a later message and are applied once.
nonisolated struct AccountSync: Equatable, Sendable {
    static let version: UInt8 = 1
    static let identityLength = 33
    static let groupIdLength = 16
    static let referenceLength = 16
    /// Longest contact name carried (UTF-8 bytes); the app limits names well below this.
    static let maximumNameBytes = 512
    /// A device list of a contact is at most `39 + 42 * 5 + 4 + 128` bytes; this is the bound.
    static let maximumListBytes = 512
    static let maximumSettings = 8
    static let requestIdLength = 16
    /// A Create of 50 members with 512 byte names is the largest request.
    static let maximumRequestPayloadBytes = 64 * 1024

    enum DecodedGroupDecision: UInt8, Sendable {
        case accepted = 1
        case declined = 2
        case left = 3
    }

    enum SettingKey: UInt8, Sendable {
        /// Value 0 or 1: send read receipts by default.
        case defaultReadReceipts = 1
    }

    struct ContactState: Equatable, Sendable {
        var identity: Data
        var verifiedAtMillis: UInt64      // 0 = not verified
        var mutedAtMillis: UInt64         // 0 = not muted
        var ttlSeconds: UInt32
        var receiptsMode: UInt8           // 0 follow default, 1 always on, 2 always off
        var name: String
    }

    enum Change: Equatable, Sendable {
        /// `0x01` The chat of this contact or group was emptied: rows at or before `stamp` go.
        case chatCleared(scope: Data)
        /// `0x02` One message was removed on this device only ("delete for me").
        case messageRemoved(scope: Data, reference: Data)
        /// `0x03` The identity was blocked or unblocked.
        case blockChanged(identity: Data, blocked: Bool)
        /// `0x04` A contact was added: identity, how, when, name, and its newest signed device list (may be empty).
        case contactAdded(identity: Data, source: UInt8, addedAtMillis: UInt64, name: String, deviceList: Data)
        /// `0x05` Name, safety number verification, mute, message timer and read receipt mode of a contact.
        case contactChanged(ContactState)
        /// `0x06` A contact was deleted.
        case contactRemoved(identity: Data)
        /// `0x07` The user accepted or declined a group invitation, or left a group.
        case groupDecision(groupId: Data, decision: DecodedGroupDecision)
        /// `0x08` Settings that follow the user: (key, value) pairs, each key at most once.
        case settings([(key: UInt8, value: UInt8)])
        /// `0x09` A group operation another device of the account asks device 1 to sign (13.9): only device 1 signs.
        /// `kind` is a Create, AddMember, RemoveMember, Rename, PromoteAdmin or DemoteAdmin (never a rotation); for a
        /// Create the group id is the one the asking device chose.
        case groupOpRequest(groupId: Data, requestId: Data, kind: GroupOpKind)

        static func == (l: Change, r: Change) -> Bool {
            switch (l, r) {
            case let (.chatCleared(a), .chatCleared(b)): return a == b
            case let (.messageRemoved(a1, a2), .messageRemoved(b1, b2)): return a1 == b1 && a2 == b2
            case let (.blockChanged(a1, a2), .blockChanged(b1, b2)): return a1 == b1 && a2 == b2
            case let (.contactAdded(a1, a2, a3, a4, a5), .contactAdded(b1, b2, b3, b4, b5)):
                return a1 == b1 && a2 == b2 && a3 == b3 && a4 == b4 && a5 == b5
            case let (.contactChanged(a), .contactChanged(b)): return a == b
            case let (.contactRemoved(a), .contactRemoved(b)): return a == b
            case let (.groupDecision(a1, a2), .groupDecision(b1, b2)): return a1 == b1 && a2 == b2
            case let (.settings(a), .settings(b)):
                return a.count == b.count && zip(a, b).allSatisfy { $0.key == $1.key && $0.value == $1.value }
            case let (.groupOpRequest(a1, a2, a3), .groupOpRequest(b1, b2, b3)): return a1 == b1 && a2 == b2 && a3 == b3
            default: return false
            }
        }

        var typeByte: UInt8 {
            switch self {
            case .chatCleared: 0x01
            case .messageRemoved: 0x02
            case .blockChanged: 0x03
            case .contactAdded: 0x04
            case .contactChanged: 0x05
            case .contactRemoved: 0x06
            case .groupDecision: 0x07
            case .settings: 0x08
            case .groupOpRequest: 0x09
            }
        }
    }

    let stampMillis: UInt64
    let change: Change

    // MARK: Encoding

    func encode() -> Data {
        var d = Data([Self.version, change.typeByte])
        d.putBE(stampMillis)
        switch change {
        case .chatCleared(let scope):
            d.putBlob16(scope)
        case let .messageRemoved(scope, reference):
            d.putBlob16(scope)
            d.append(reference)
        case let .blockChanged(identity, blocked):
            d.append(identity)
            d.append(blocked ? 1 : 0)
        case let .contactAdded(identity, source, addedAt, name, list):
            d.append(identity)
            d.append(source)
            d.putBE(addedAt)
            d.putBlob16(Data(name.utf8))
            d.putBlob16(list)
        case .contactChanged(let s):
            d.append(s.identity)
            d.putBE(s.verifiedAtMillis)
            d.putBE(s.mutedAtMillis)
            d.putBE(s.ttlSeconds)
            d.append(s.receiptsMode)
            d.putBlob16(Data(s.name.utf8))
        case .contactRemoved(let identity):
            d.append(identity)
        case let .groupDecision(groupId, decision):
            d.append(groupId)
            d.append(decision.rawValue)
        case .settings(let pairs):
            d.append(UInt8(pairs.count))
            for p in pairs { d.append(p.key); d.append(p.value) }
        case let .groupOpRequest(groupId, requestId, kind):
            d.append(groupId)
            d.append(requestId)
            d.append(kind.kindByte)
            let payload = (try? kind.encodedPayload()) ?? Data()
            d.putBE(UInt32(payload.count))
            d.append(payload)
        }
        return d
    }

    // MARK: Decoding

    /// Strict decoder: known version and type, exact lengths, valid UTF-8, bounded
    /// strings, every enumerated value in range, nothing left over.
    static func decode(_ bytes: Data) -> AccountSync? {
        var r = Reader(bytes)
        guard r.u8() == version, let type = r.u8(), let stamp = r.u64() else { return nil }
        let change: Change?
        switch type {
        case 0x01:
            guard let scope = r.scope() else { return nil }
            change = .chatCleared(scope: scope)
        case 0x02:
            guard let scope = r.scope(), let ref = r.bytes(referenceLength) else { return nil }
            change = .messageRemoved(scope: scope, reference: ref)
        case 0x03:
            guard let id = r.bytes(identityLength), let flag = r.u8(), flag <= 1 else { return nil }
            change = .blockChanged(identity: id, blocked: flag == 1)
        case 0x04:
            guard let id = r.bytes(identityLength), let source = r.u8(), source <= 2,
                  let added = r.u64(), let nameBytes = r.blob16(max: maximumNameBytes),
                  let name = String(data: nameBytes, encoding: .utf8),
                  let list = r.blob16(max: maximumListBytes) else { return nil }
            change = .contactAdded(identity: id, source: source, addedAtMillis: added, name: name, deviceList: list)
        case 0x05:
            guard let id = r.bytes(identityLength), let verified = r.u64(), let muted = r.u64(),
                  let ttl = r.u32(), let mode = r.u8(), mode <= 2,
                  let nameBytes = r.blob16(max: maximumNameBytes),
                  let name = String(data: nameBytes, encoding: .utf8) else { return nil }
            change = .contactChanged(ContactState(identity: id, verifiedAtMillis: verified, mutedAtMillis: muted, ttlSeconds: ttl, receiptsMode: mode, name: name))
        case 0x06:
            guard let id = r.bytes(identityLength) else { return nil }
            change = .contactRemoved(identity: id)
        case 0x07:
            guard let gid = r.bytes(groupIdLength), let raw = r.u8(), let dec = DecodedGroupDecision(rawValue: raw) else { return nil }
            change = .groupDecision(groupId: gid, decision: dec)
        case 0x08:
            guard let n = r.u8(), n >= 1, Int(n) <= maximumSettings else { return nil }
            var pairs: [(key: UInt8, value: UInt8)] = []
            var seen = Set<UInt8>()
            for _ in 0..<Int(n) {
                guard let k = r.u8(), let v = r.u8(), let key = SettingKey(rawValue: k), seen.insert(k).inserted else { return nil }
                switch key {
                case .defaultReadReceipts: guard v <= 1 else { return nil }
                }
                pairs.append((k, v))
            }
            change = .settings(pairs)
        case 0x09:
            guard let gid = r.bytes(groupIdLength), let rid = r.bytes(requestIdLength), let kindByte = r.u8(),
                  // A rotation is no request (a device other than 1 rotates without an operation), 0 is no kind.
                  (0x01...0x06).contains(kindByte),
                  let len = r.u32(), len <= UInt32(maximumRequestPayloadBytes), let payload = r.bytes(Int(len)),
                  let kind = GroupOpKind.decode(kindByte: kindByte, payload: payload) else { return nil }
            change = .groupOpRequest(groupId: gid, requestId: rid, kind: kind)
        default:
            return nil
        }
        guard let change, r.isAtEnd else { return nil }
        return AccountSync(stampMillis: stamp, change: change)
    }

    /// The object a last-writer-wins change is about; nil for the changes applied once.
    var lastWriterKey: String? {
        switch change {
        case .blockChanged(let id, _): return "block." + id.hexString
        case .contactChanged(let s): return "contact." + s.identity.hexString
        case .settings: return "settings"
        default: return nil
        }
    }

    // MARK: Byte reader

    private struct Reader {
        let b: [UInt8]
        var i = 0
        init(_ d: Data) { b = [UInt8](d) }
        var isAtEnd: Bool { i == b.count }
        mutating func u8() -> UInt8? { guard i < b.count else { return nil }; defer { i += 1 }; return b[i] }
        mutating func bytes(_ n: Int) -> Data? {
            guard n >= 0, i + n <= b.count else { return nil }
            defer { i += n }
            return Data(b[i..<(i + n)])
        }
        mutating func u32() -> UInt32? {
            guard let d = bytes(4) else { return nil }
            return d.reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        }
        mutating func u64() -> UInt64? {
            guard let d = bytes(8) else { return nil }
            return d.reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
        }
        mutating func blob16(max: Int) -> Data? {
            guard let h = bytes(2) else { return nil }
            let n = Int(h[h.startIndex]) << 8 | Int(h[h.startIndex + 1])
            guard n <= max else { return nil }
            return bytes(n)
        }
        /// A scope: a contact identity (33 bytes) or a group id (16 bytes), with a u16 length.
        mutating func scope() -> Data? {
            guard let s = blob16(max: AccountSync.identityLength), s.count == AccountSync.identityLength || s.count == AccountSync.groupIdLength else { return nil }
            return s
        }
    }
}

private extension Data {
    nonisolated mutating func putBE(_ v: UInt64) { append(contentsOf: Swift.withUnsafeBytes(of: v.bigEndian) { Array($0) }) }
    nonisolated mutating func putBE(_ v: UInt32) { append(contentsOf: Swift.withUnsafeBytes(of: v.bigEndian) { Array($0) }) }
    nonisolated mutating func putBlob16(_ blob: Data) {
        append(contentsOf: Swift.withUnsafeBytes(of: UInt16(blob.count).bigEndian) { Array($0) })
        append(blob)
    }
    nonisolated var hexString: String { map { String(format: "%02x", $0) }.joined() }
}

/// The receiver rules of `accountSync` that do not need a store (`ChatStore.handleAccountSync`), pure so the shared Rust
/// client core replays them from golden vectors.
nonisolated enum AccountSyncRules {
    /// A change stamp is trusted at most this far ahead of this device's clock.
    static let maximumStampSkewMillis: UInt64 = 5 * 60 * 1000
    /// Longest message timer accepted from a sibling: the relay keeps a message at most 7 days.
    static let maximumSyncedTTL: UInt32 = 7 * 86_400
    /// A synced block of an identity that is not a contact is applied only while the list has fewer entries.
    static let maximumSyncedBlocks = 100

    /// A stamp from the future is clamped to a little ahead of this clock: a stolen device that is still listed cannot pin
    /// an object to a stamp that no later change could beat, nor empty a chat "up to" a time that has not come.
    static func clampedStamp(_ stamp: UInt64, nowMillis: UInt64) -> UInt64 {
        min(stamp, nowMillis &+ maximumStampSkewMillis)
    }

    /// Last writer wins, per object. An equal stamp is the same change again.
    static func isStale(held: UInt64?, clamped: UInt64) -> Bool {
        guard let held else { return false }
        return held >= clamped
    }

    /// A synced block is applied only for a contact we hold, or while the block list is small.
    static func blockChangeAllowed(identity: Data, ownIdentity: Data, isContact: Bool, alreadyBlocked: Bool, blockedCount: Int) -> Bool {
        identity != ownIdentity && (isContact || alreadyBlocked || blockedCount < maximumSyncedBlocks)
    }

    static func contactChangeValid(ttlSeconds: UInt32, isContact: Bool) -> Bool {
        ttlSeconds >= 1 && ttlSeconds <= maximumSyncedTTL && isContact
    }
}

/// Which side a mirrored row belongs to, for the transcript receiver.
nonisolated enum SiblingScope: Equatable, Sendable {
    case contact(Data)
    case group(Data)

    init?(_ scope: Data) {
        switch scope.count {
        case AccountSync.identityLength: self = .contact(scope)
        case AccountSync.groupIdLength: self = .group(scope)
        default: return nil
        }
    }
}

// MARK: - Group plaintext to transcript inner

extension MessageActionCodec {
    /// The inner plaintext a `sentTranscript` carries for a group message or
    /// action: `kind || body` of the 1:1 form (11.7), made from the plaintext
    /// that was sender-key encrypted for the group (`0x01` text is the plaintext
    /// itself, an action is tagged `tag_version || action || body`).
    static func transcriptInner(groupKind: RelayClient.InnerEnvelopeKind, groupPlaintext p: Data) -> Data? {
        switch groupKind {
        case .groupChat:
            return Data([RelayClient.InnerEnvelopeKind.chat.rawValue]) + p
        case .groupAction:
            guard p.count >= 2, p[p.startIndex] == groupTagVersion else { return nil }
            let kind: UInt8
            switch p[p.startIndex + 1] {
            case 1: kind = 0x0D
            case 2: kind = 0x0E
            case 3: kind = 0x0F
            case 4: kind = 0x10
            default: return nil
            }
            return Data([kind]) + p.dropFirst(2)
        default:
            return nil
        }
    }
}
