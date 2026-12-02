import Foundation
import PizziniCryptoCore

/// Wire formats and receiver rules of the linked-device inner kinds
/// (docs/PROTOCOL.md 11.9): `deviceList` 0x13 (see `SignedDeviceList`),
/// `sentTranscript` 0x14 and `readSync` 0x15.

// MARK: - sentTranscript (0x14)

/// A copy of a message one of our devices sent, delivered to our other
/// devices so each of them shows the whole conversation.
///
/// ```
/// [16]    message_id            the id the original envelope carried
/// u64     sent_at               unix milliseconds
/// u16blob recipient             33 bytes: a contact's identity, or 16 bytes: a group id
/// ...     inner                 the original inner plaintext, kind byte first (at least 1 byte)
/// ```
nonisolated struct SentTranscript: Equatable, Sendable {
    static let messageIdLength = 16
    static let identityLength = 33
    static let groupIdLength = 16
    /// Inner kinds a transcript may carry: everything a user does in a chat
    /// that the other own devices must show too (docs/PROTOCOL.md 11.9): chat
    /// text `0x01`, one chunk of a file or voice note `0x05`, reply `0x0D`,
    /// edit `0x0E`, delete for everyone `0x0F` and reaction `0x10`. Everything
    /// else (acks, receipts, chain material, group keys and operations, and
    /// above all device lists, transcripts and account syncs themselves) is
    /// refused, so a transcript can never become a general tunnel.
    static let allowedInnerKinds: Set<UInt8> = [0x01, 0x05, 0x0D, 0x0E, 0x0F, 0x10]
    /// Largest accepted transcript body: a chat message in the biggest padding bucket.
    static let maximumInnerLength = 262_144

    enum Scope: Equatable, Sendable {
        case peer(Data)
        case group(Data)
    }

    let messageId: Data
    let sentAtMillis: UInt64
    let recipient: Data
    let inner: Data

    var scope: Scope? {
        switch recipient.count {
        case Self.identityLength: return .peer(recipient)
        case Self.groupIdLength: return .group(recipient)
        default: return nil
        }
    }

    var innerKind: UInt8? { inner.first }

    func encode() -> Data {
        var d = Data()
        d.append(messageId)
        d.append(contentsOf: withUnsafeBytes(of: sentAtMillis.bigEndian) { Array($0) })
        d.append(contentsOf: withUnsafeBytes(of: UInt16(recipient.count).bigEndian) { Array($0) })
        d.append(recipient)
        d.append(inner)
        return d
    }

    /// Strict decoder: lengths exact, recipient 33 or 16 bytes, inner kind
    /// allowed, inner not larger than the padding limit.
    static func decode(_ bytes: Data) -> SentTranscript? {
        let b = [UInt8](bytes)
        guard b.count >= 16 + 8 + 2 + Self.groupIdLength + 1 else { return nil }
        let id = Data(b[0..<16])
        var at: UInt64 = 0
        for i in 16..<24 { at = (at << 8) | UInt64(b[i]) }
        let rl = (Int(b[24]) << 8) | Int(b[25])
        guard rl == identityLength || rl == groupIdLength, b.count >= 26 + rl + 1 else { return nil }
        let recipient = Data(b[26..<(26 + rl)])
        let inner = Data(b[(26 + rl)...])
        guard let kind = inner.first, allowedInnerKinds.contains(kind), inner.count <= maximumInnerLength else {
            return nil
        }
        return SentTranscript(messageId: id, sentAtMillis: at, recipient: recipient, inner: inner)
    }
}

// MARK: - readSync (0x15)

/// "I read this conversation up to this message", delivered to our other
/// devices so they clear their unread marks.
///
/// ```
/// u16blob scope        33 bytes: a contact's identity, or 16 bytes: a group id
/// [16]    up_to        message id of the newest message read
/// u64     read_at      unix milliseconds
/// ```
nonisolated struct ReadSync: Equatable, Sendable {
    let scope: Data
    let upToMessageId: Data
    let readAtMillis: UInt64

    func encode() -> Data {
        var d = Data()
        d.append(contentsOf: withUnsafeBytes(of: UInt16(scope.count).bigEndian) { Array($0) })
        d.append(scope)
        d.append(upToMessageId)
        d.append(contentsOf: withUnsafeBytes(of: readAtMillis.bigEndian) { Array($0) })
        return d
    }

    static func decode(_ bytes: Data) -> ReadSync? {
        let b = [UInt8](bytes)
        guard b.count >= 2 else { return nil }
        let sl = (Int(b[0]) << 8) | Int(b[1])
        guard sl == SentTranscript.identityLength || sl == SentTranscript.groupIdLength,
              b.count == 2 + sl + 16 + 8 else { return nil }
        let scope = Data(b[2..<(2 + sl)])
        let upTo = Data(b[(2 + sl)..<(2 + sl + 16)])
        var at: UInt64 = 0
        for i in (2 + sl + 16)..<b.count { at = (at << 8) | UInt64(b[i]) }
        return ReadSync(scope: scope, upToMessageId: upTo, readAtMillis: at)
    }
}

// MARK: - Receiver rules

nonisolated enum DeviceReceiveRules {
    /// `sentTranscript` and `readSync` are accepted only from another device
    /// of OUR OWN account: the verified sealed-sender identity is ours, the
    /// device is not this one, and it is named in our own device list. A
    /// contact (or anyone else) cannot make us show a message as "sent by me".
    static func isOwnSibling(
        sender: Data,
        senderDevice: UInt8,
        ownIdentity: Data,
        ownDevice: UInt8,
        ownDevices: [UInt8],
    ) -> Bool {
        sender == ownIdentity && senderDevice != ownDevice && ownDevices.contains(senderDevice)
    }

    /// Plausibility of a transcript timestamp: not more than a day ahead of
    /// `now`, and not older than the 7 day relay queue limit plus one day.
    static func isPlausible(sentAtMillis: UInt64, now: Date) -> Bool {
        let nowMs = Int64(now.timeIntervalSince1970 * 1000)
        let at = Int64(clamping: sentAtMillis)
        return at <= nowMs + 86_400_000 && at >= nowMs - 8 * 86_400_000
    }
}

// MARK: - Fan-out planning

nonisolated enum DeviceFanout {
    /// Devices a message to a contact is encrypted for: the devices of the
    /// newest list we hold for the contact; with no list, device 1 (a contact
    /// on an app that predates linked devices has exactly one).
    static func recipientDevices(contactList: DeviceList?) -> [UInt8] {
        contactList?.deviceIDs ?? [1]
    }

    /// Our other devices, which get a `sentTranscript` or `readSync`.
    static func siblingDevices(ownList: DeviceList?, ownDevice: UInt8) -> [UInt8] {
        (ownList?.deviceIDs ?? [1]).filter { $0 != ownDevice }
    }

    /// Group sender-key distribution goes to every device of every member
    /// (members other than us), plus our own other devices so that they can
    /// read what we send from this device.
    static func groupDistributionTargets(
        members: [Data],
        lists: [Data: DeviceList],
        ownIdentity: Data,
        ownList: DeviceList?,
        ownDevice: UInt8,
    ) -> [(identity: Data, device: UInt8)] {
        var out: [(identity: Data, device: UInt8)] = []
        for m in members where m != ownIdentity {
            for d in recipientDevices(contactList: lists[m]) { out.append((m, d)) }
        }
        for d in siblingDevices(ownList: ownList, ownDevice: ownDevice) { out.append((ownIdentity, d)) }
        return out
    }
}

// MARK: - Relay wire version

/// Which relay protocol version this client speaks to one relay, and how it
/// finds out (docs/PROTOCOL.md 7.13.10). The live relays at the time of writing
/// run version 3, so a build that supports linked devices must keep working
/// against them: it speaks version 4 only when it has a reason to (a linked
/// device exists, or a contact has one) and the relay is not known to refuse it.
nonisolated enum RelayWireDecision {
    enum Mode: Equatable, Sendable { case v3, v4 }

    /// A relay found to answer only version 3 is asked again for version 4 after this long.
    static let reprobeInterval: TimeInterval = 15 * 60
    /// A relay is held to be version 3 only after two failed version 4 attempts
    /// (each followed by a version 3 connection that got its STATUS answer) at
    /// least this far apart: one dropped connection proves nothing.
    static let evidenceSpacing: TimeInterval = 60
    /// The first piece of evidence is forgotten after this long.
    static let evidenceLifetime: TimeInterval = 30 * 60

    struct Knowledge: Equatable, Sendable {
        /// The relay answered a STATUS request on a version 4 connection with protocol version 4.
        var confirmedV4 = false
        /// Sticky: the relay ever did. A relay that has seen a version 4 HELLO of this account refuses
        /// HELLO version 3 for it (docs/PROTOCOL.md 7.13.1), so falling back to version 3 after a
        /// dropped connection would lock this device out; once confirmed, version 4 stays.
        var everConfirmedV4 = false
        /// A version 4 HELLO ended the connection before the relay sent anything: the next
        /// attempt uses version 3, and what that attempt shows decides (see `Observation`).
        var provisionalV3 = false
        /// When the relay was last found to be version 3 only.
        var v3OnlySince: Date?
        /// When a version 4 attempt failed and version 3 then answered: the first
        /// of the two independent pieces of evidence.
        var firstEvidenceAt: Date?
    }

    /// The HELLO version to use for the next connection.
    /// - `needsV4`: this device is not device 1, or the account or any contact
    ///   has a second device; otherwise version 3 does everything.
    static func nextMode(needsV4: Bool, knowledge: Knowledge, now: Date) -> Mode {
        guard needsV4 else { return .v3 }
        if knowledge.everConfirmedV4 { return .v4 }
        if knowledge.provisionalV3 { return .v3 }
        if let since = knowledge.v3OnlySince, now.timeIntervalSince(since) < reprobeInterval { return .v3 }
        return .v4
    }

    /// What a connection teaches. A relay that does not know version 4 closes
    /// the connection on the HELLO and sends nothing, exactly like a refused
    /// HELLO for any other reason (clock more than 60 seconds off, bad
    /// signature), so a close proves nothing by itself. It is held against
    /// version 4 only after a version 3 connection to the same relay then
    /// stayed up long enough to receive its STATUS answer.
    enum Observation: Equatable {
        /// STATUS_RESPONSE with protocol version 4 on a version 4 connection.
        case v4StatusAnswered
        /// A version 4 connection ended before the relay sent a single frame.
        case v4ClosedBeforeAnyFrame
        /// STATUS_RESPONSE with protocol version 3 on a version 3 connection.
        case v3StatusAnswered
    }

    static func update(_ knowledge: Knowledge, after observation: Observation, now: Date) -> Knowledge {
        var k = knowledge
        switch observation {
        case .v4StatusAnswered:
            k.confirmedV4 = true
            k.everConfirmedV4 = true
            k.provisionalV3 = false
            k.v3OnlySince = nil
            k.firstEvidenceAt = nil
        case .v4ClosedBeforeAnyFrame:
            k.confirmedV4 = false
            k.provisionalV3 = true
        case .v3StatusAnswered:
            if k.provisionalV3 {
                k.provisionalV3 = false
                if let first = k.firstEvidenceAt, now.timeIntervalSince(first) <= evidenceLifetime {
                    // Evidence closer than `evidenceSpacing` to the first counts
                    // as the same event: the next attempt may add the second.
                    if now.timeIntervalSince(first) >= evidenceSpacing { k.v3OnlySince = now }
                } else {
                    k.firstEvidenceAt = now
                }
            }
        }
        return k
    }
}
