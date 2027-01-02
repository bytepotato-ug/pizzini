import Foundation

/// The chain head a sender puts in front of every group text and group action (PROTOCOL 13.6): `0xFF 0x01`, the
/// sender's `currentEpoch` (8 bytes, big endian) and the digest of the last operation it applied (32 bytes). It sits
/// INSIDE the sender-key plaintext, so only members read it and it is bound to the sender's chain.
///
/// Why it exists: an admin can sign different valid operations for one epoch and hand each to other members, and every
/// member then holds a consistent, different chain without ever seeing the other branch. Members who talk to each other
/// carry their heads along, so the first two messages across the split show that the two sides disagree. This does not
/// stop a split, it makes it visible.
///
/// A valid UTF-8 text never starts with `0xFF`, and an action starts with its tag version, so the marker cannot be
/// mistaken for an old plaintext. The head is mandatory: a plaintext without it is dropped by the receiver. File chunks
/// and key distributions carry no head.
struct GroupChatHead: Equatable, Sendable {
    static let marker: UInt8 = 0xFF
    static let version: UInt8 = 0x01
    static let digestSize = 32
    /// Marker, version, epoch, digest.
    static let size = 2 + 8 + digestSize

    let epoch: UInt64
    let lastOpDigest: Data

    /// `head || plaintext`, or nil when the digest is not 32 bytes (a state that cannot send).
    static func wrap(epoch: UInt64, lastOpDigest: Data, plaintext: Data) -> Data? {
        guard lastOpDigest.count == digestSize else { return nil }
        var out = Data(capacity: size + plaintext.count)
        out.append(marker)
        out.append(version)
        for shift in stride(from: 56, through: 0, by: -8) {
            out.append(UInt8(truncatingIfNeeded: epoch >> UInt64(shift)))
        }
        out.append(lastOpDigest)
        out.append(plaintext)
        return out
    }

    /// The head and the plaintext behind it. nil for anything that does not start with a complete head of this version.
    static func split(_ plaintext: Data) -> (head: GroupChatHead, rest: Data)? {
        guard plaintext.count >= size else { return nil }
        let bytes = Array(plaintext.prefix(size))
        guard bytes[0] == marker, bytes[1] == version else { return nil }
        var epoch: UInt64 = 0
        for b in bytes[2..<10] { epoch = (epoch << 8) | UInt64(b) }
        let head = GroupChatHead(epoch: epoch, lastOpDigest: Data(bytes[10..<size]))
        return (head, Data(plaintext.dropFirst(size)))
    }
}

/// How a sender's head relates to our own chain.
enum GroupHeadVerdict: Equatable, Sendable {
    /// The sender is further along: we wait for operations.
    case ahead
    /// The epoch is outside the digest window (or before a snapshot): nothing to compare with.
    case unverifiable
    case consistent
    /// The sender is on a branch that lost a contested epoch here.
    case stale
    /// The sender holds another operation for an epoch we know.
    case diverged
}

/// What we remember about the last divergent head of one member. Memory only.
struct GroupHeadRecord: Equatable, Sendable {
    let epoch: UInt64
    let digest: Data
    /// Our own head when the first of these arrived: a change of our own state starts the count again.
    let ourEpoch: UInt64
    let ourDigest: Data
    var count: Int
    var warned: Bool
}

extension ChatGroup {
    /// Two divergent heads in a row at an unchanged own state are needed before a warning: right after a contested epoch
    /// is decided a member can lie on the other branch for a moment, which is normal.
    static let headWarnThreshold = 2

    func headVerdict(_ head: GroupChatHead) -> GroupHeadVerdict {
        if head.epoch > currentEpoch { return .ahead }
        let expected = head.epoch == currentEpoch ? lastOpDigest : digest(forEpoch: head.epoch)
        guard let expected else { return .unverifiable }
        if expected == head.lastOpDigest { return .consistent }
        if undo.lost.contains(head.lastOpDigest) { return .stale }
        return .diverged
    }

    /// Judge a head received from `sender` and update the warning state. True exactly once per member and divergent
    /// head, when the warning is due now. Changes no group state.
    mutating func noteHead(_ head: GroupChatHead, from sender: Data) -> Bool {
        guard headVerdict(head) == .diverged else {
            headRecords[sender] = nil
            return false
        }
        if var record = headRecords[sender], record.epoch == head.epoch, record.digest == head.lastOpDigest,
           record.ourEpoch == currentEpoch, record.ourDigest == lastOpDigest
        {
            record.count += 1
            let due = record.count >= Self.headWarnThreshold && !record.warned
            if due { record.warned = true }
            headRecords[sender] = record
            return due
        }
        headRecords[sender] = GroupHeadRecord(
            epoch: head.epoch, digest: head.lastOpDigest, ourEpoch: currentEpoch, ourDigest: lastOpDigest,
            count: 1, warned: false,
        )
        return Self.headWarnThreshold <= 1
    }
}
