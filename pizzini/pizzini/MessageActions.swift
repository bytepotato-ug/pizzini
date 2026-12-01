import CryptoKit
import Foundation

// Message actions: replies, edits, delete for everyone, reactions.
//
// Wire format (docs/PROTOCOL.md section 11.7):
//
//   1:1   0x0D reply     [16] target || utf8 text
//         0x0E edit      [16] target || utf8 new text
//         0x0F delete    [16] target
//         0x10 reaction  [16] target || u8 len || utf8 emoji   (len 0 = remove)
//   group 0x11 groupAction  [16] group_id || SenderKeyMessage
//         plaintext of the SenderKeyMessage:
//             u8 tag_version (0x01) || u8 action (1 reply, 2 edit, 3 delete,
//             4 reaction) || the same body as the 1:1 kind
//
// This file holds the codecs and the receiver rules as pure functions over
// a message log, so every rule is unit-testable without a ChatStore.

// MARK: - Constants

enum MessageActionLimits {
    /// Edit and delete for everyone are accepted only while the target
    /// is at most this old, measured on the local row timestamp (send
    /// time on the sender, receive time on the receiver).
    static let editDeleteWindow: TimeInterval = 48 * 60 * 60
    /// Upper bound for the UTF-8 text of a reply or an edit. Chat
    /// itself has no wire limit; actions get one so a peer cannot use
    /// an edit to grow a stored row without bound.
    static let maxTextBytes = 32 * 1024
    /// Longest accepted reaction (one grapheme cluster, UTF-8 bytes).
    static let maxEmojiBytes = 32
    /// At most this many reactions are kept on one message.
    static let maxReactionsPerMessage = 256
    static let targetLength = 16
}

// MARK: - Action model

enum MessageAction: Equatable, Sendable {
    case reply(target: Data, text: String)
    case edit(target: Data, text: String)
    case deleteForEveryone(target: Data)
    /// `emoji == nil` removes the sender's reaction.
    case reaction(target: Data, emoji: String?)

    var target: Data {
        switch self {
        case .reply(let t, _), .edit(let t, _), .deleteForEveryone(let t), .reaction(let t, _):
            return t
        }
    }
}

enum MessageActionCodecError: Error, Equatable {
    case tooShort
    case badTargetLength
    case invalidUTF8
    case emptyText
    case textTooLong
    case invalidEmoji
    case lengthMismatch
    case trailingBytes
    case unsupportedVersion(UInt8)
    case unknownAction(UInt8)
    case wrongKind
}

enum MessageActionCodec {
    // MARK: 1:1 (inner kind byte + body)

    static func kind(of action: MessageAction) -> UInt8 {
        switch action {
        case .reply: return 0x0D
        case .edit: return 0x0E
        case .deleteForEveryone: return 0x0F
        case .reaction: return 0x10
        }
    }

    /// Body only (no kind byte). Throws if the action itself is not valid
    /// to send (bad target length, empty or oversized text, bad emoji).
    static func encodeBody(_ action: MessageAction) throws -> Data {
        var out = Data()
        guard action.target.count == MessageActionLimits.targetLength else {
            throw MessageActionCodecError.badTargetLength
        }
        out.append(action.target)
        switch action {
        case .reply(_, let text), .edit(_, let text):
            let bytes = Data(text.utf8)
            guard !bytes.isEmpty else { throw MessageActionCodecError.emptyText }
            guard bytes.count <= MessageActionLimits.maxTextBytes else {
                throw MessageActionCodecError.textTooLong
            }
            out.append(bytes)
        case .deleteForEveryone:
            break
        case .reaction(_, let emoji):
            if let emoji {
                guard isValidReactionEmoji(emoji) else { throw MessageActionCodecError.invalidEmoji }
                let bytes = Data(emoji.utf8)
                out.append(UInt8(bytes.count))
                out.append(bytes)
            } else {
                out.append(0)
            }
        }
        return out
    }

    /// Full inner plaintext: `kind || body`.
    static func encodeInner(_ action: MessageAction) throws -> Data {
        var out = Data([kind(of: action)])
        out.append(try encodeBody(action))
        return out
    }

    /// Decode the body that follows inner kind `kindByte`.
    static func decode(kind kindByte: UInt8, body: Data) throws -> MessageAction {
        let body = Data(body) // re-base indices
        guard body.count >= MessageActionLimits.targetLength else {
            throw MessageActionCodecError.tooShort
        }
        let target = body.prefix(MessageActionLimits.targetLength)
        let rest = body.dropFirst(MessageActionLimits.targetLength)
        switch kindByte {
        case 0x0D, 0x0E:
            let text = try decodeText(rest)
            return kindByte == 0x0D
                ? .reply(target: Data(target), text: text)
                : .edit(target: Data(target), text: text)
        case 0x0F:
            guard rest.isEmpty else { throw MessageActionCodecError.trailingBytes }
            return .deleteForEveryone(target: Data(target))
        case 0x10:
            guard let lenByte = rest.first else { throw MessageActionCodecError.tooShort }
            let len = Int(lenByte)
            let emojiBytes = rest.dropFirst()
            guard emojiBytes.count == len else { throw MessageActionCodecError.lengthMismatch }
            if len == 0 { return .reaction(target: Data(target), emoji: nil) }
            guard len <= MessageActionLimits.maxEmojiBytes else { throw MessageActionCodecError.invalidEmoji }
            guard let emoji = String(data: Data(emojiBytes), encoding: .utf8) else {
                throw MessageActionCodecError.invalidUTF8
            }
            guard isValidReactionEmoji(emoji) else { throw MessageActionCodecError.invalidEmoji }
            return .reaction(target: Data(target), emoji: emoji)
        default:
            throw MessageActionCodecError.wrongKind
        }
    }

    private static func decodeText(_ bytes: Data) throws -> String {
        guard !bytes.isEmpty else { throw MessageActionCodecError.emptyText }
        guard bytes.count <= MessageActionLimits.maxTextBytes else {
            throw MessageActionCodecError.textTooLong
        }
        guard let text = String(data: Data(bytes), encoding: .utf8) else {
            throw MessageActionCodecError.invalidUTF8
        }
        // A text made only of whitespace is as empty as no text.
        guard !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw MessageActionCodecError.emptyText
        }
        return text
    }

    // MARK: Group (plaintext of the SenderKeyMessage)

    static let groupTagVersion: UInt8 = 0x01

    private static func groupActionByte(_ action: MessageAction) -> UInt8 {
        switch action {
        case .reply: return 1
        case .edit: return 2
        case .deleteForEveryone: return 3
        case .reaction: return 4
        }
    }

    static func encodeGroupPlaintext(_ action: MessageAction) throws -> Data {
        var out = Data([groupTagVersion, groupActionByte(action)])
        out.append(try encodeBody(action))
        return out
    }

    static func decodeGroupPlaintext(_ plaintext: Data) throws -> MessageAction {
        let p = Data(plaintext)
        guard p.count >= 2 else { throw MessageActionCodecError.tooShort }
        guard p[0] == groupTagVersion else { throw MessageActionCodecError.unsupportedVersion(p[0]) }
        let kindByte: UInt8
        switch p[1] {
        case 1: kindByte = 0x0D
        case 2: kindByte = 0x0E
        case 3: kindByte = 0x0F
        case 4: kindByte = 0x10
        default: throw MessageActionCodecError.unknownAction(p[1])
        }
        return try decode(kind: kindByte, body: p.dropFirst(2))
    }

    // MARK: Group reference id

    /// A group message is sent as one SenderKeyMessage that every member
    /// receives byte for byte, but each pairwise leg has its own random
    /// USMC message id, so no leg id can name the message group-wide.
    /// The reference id is a hash that sender and receivers compute alike:
    /// the first 16 bytes of
    /// SHA-256("pizzini.group-ref.v1" || group_id || sender_identity || SenderKeyMessage).
    /// Group attachments use their attachment id instead.
    static func groupReferenceId(groupId: Data, senderIdentity: Data, senderKeyMessage: Data) -> Data {
        var h = SHA256()
        h.update(data: Data("pizzini.group-ref.v1".utf8))
        h.update(data: groupId)
        h.update(data: senderIdentity)
        h.update(data: senderKeyMessage)
        return Data(h.finalize().prefix(MessageActionLimits.targetLength))
    }

    // MARK: Emoji validation

    /// Exactly one grapheme cluster, at most 32 UTF-8 bytes, built from
    /// emoji scalars only (plus joiners, variation selectors, skin tones,
    /// tag characters and the keycap mark). Controls, bidirectional
    /// overrides and plain letters are rejected.
    static func isValidReactionEmoji(_ s: String) -> Bool {
        guard s.count == 1, s.utf8.count <= MessageActionLimits.maxEmojiBytes else { return false }
        var sawEmoji = false
        for u in s.unicodeScalars {
            switch u.value {
            case 0x200D, 0xFE0F, 0x20E3: continue
            case 0xE0020...0xE007F: continue // tag sequences (subdivision flags)
            case 0x1F3FB...0x1F3FF: sawEmoji = true // skin tones
            case 0x1F1E6...0x1F1FF: sawEmoji = true // regional indicators
            default:
                guard u.properties.isEmoji else { return false }
                // ASCII digits, # and * are emoji only as keycap bases.
                if u.value < 0x80 {
                    guard s.unicodeScalars.contains(where: { $0.value == 0x20E3 }) else { return false }
                }
                sawEmoji = true
            }
        }
        return sawEmoji
    }
}

// MARK: - Stored reaction

struct MessageReaction: Codable, Equatable, Sendable {
    /// 33-byte identity of the reactor; empty for the local user.
    let reactor: Data
    let emoji: String
    let at: Date

    var isMine: Bool { reactor.isEmpty }
}

// MARK: - Receiver rules

enum MessageActionOutcome: Equatable {
    case applied
    case ignored(Reason)

    enum Reason: Equatable {
        case unknownTarget      // no row of that author with that id
        case outsideWindow
        case alreadyDeleted
        case notEditable        // attachment, system row, ...
        case invalid
    }
}

/// Pure receiver rules. `isAuthor` says whether a row was written by the
/// authenticated sender of the action: in a 1:1 chat that is every
/// `.peer` row, in a group it is every `.peer` row whose `senderPeerId`
/// equals the sender-key sender. Rows the sender did not author are never
/// consulted by edit and delete, which is what makes it impossible for an
/// action to change someone else's message: a wrong-author target and an
/// unknown target look the same, `unknownTarget`.
enum MessageActionRules {
    /// Every reference by which a row can be named.
    ///
    /// A 1:1 row is named by its message id (the id the receiver ACKs,
    /// which sender and receiver both hold) or its attachment id. A group
    /// row is named by its reference id or attachment id. A group row's
    /// `messageId` is the id of ONE pairwise leg and means nothing to the
    /// other members, so it is never a valid reference there.
    static func references(of row: PersistedMessage) -> [Data] {
        var out: [Data] = []
        if let r = row.refId { out.append(r) }
        if let a = row.attachment?.attachmentId { out.append(a) }
        let isGroupRow = row.refId != nil || row.groupMessageId != nil || row.senderPeerId != nil
        if !isGroupRow, let m = row.messageId { out.append(m) }
        return out
    }

    /// The id a sender puts into an action to name `row`.
    static func referenceId(of row: PersistedMessage) -> Data? {
        let isGroupRow = row.refId != nil || row.groupMessageId != nil || row.senderPeerId != nil
        if isGroupRow { return row.refId ?? row.attachment?.attachmentId }
        return row.messageId ?? row.attachment?.attachmentId
    }

    static func locate(
        target: Data,
        in log: [PersistedMessage],
        where predicate: (PersistedMessage) -> Bool,
    ) -> Int? {
        guard target.count == MessageActionLimits.targetLength else { return nil }
        return log.firstIndex { row in
            row.kind != .system && predicate(row) && references(of: row).contains(target)
        }
    }

    /// Returns the tombstoned attachment (so the caller can erase its
    /// bytes from the sandbox), if any.
    struct DeleteResult {
        var outcome: MessageActionOutcome
        var removedAttachment: AttachmentInfo?
    }

    static func applyEdit(
        target: Data,
        newText: String,
        in log: inout [PersistedMessage],
        now: Date,
        isAuthor: (PersistedMessage) -> Bool,
    ) -> MessageActionOutcome {
        guard let idx = locate(target: target, in: log, where: isAuthor) else {
            return .ignored(.unknownTarget)
        }
        let row = log[idx]
        guard row.deletedAt == nil else { return .ignored(.alreadyDeleted) }
        guard row.kind == .whisper || row.kind == .preKey, row.attachment == nil else {
            return .ignored(.notEditable)
        }
        guard withinWindow(row: row, now: now) else { return .ignored(.outsideWindow) }
        guard Data(newText.utf8).count <= MessageActionLimits.maxTextBytes,
              !newText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        else { return .ignored(.invalid) }
        log[idx].text = newText
        log[idx].editedAt = now
        return .applied
    }

    static func applyDelete(
        target: Data,
        in log: inout [PersistedMessage],
        now: Date,
        isAuthor: (PersistedMessage) -> Bool,
    ) -> DeleteResult {
        guard let idx = locate(target: target, in: log, where: isAuthor) else {
            return DeleteResult(outcome: .ignored(.unknownTarget), removedAttachment: nil)
        }
        let row = log[idx]
        guard row.deletedAt == nil else {
            return DeleteResult(outcome: .ignored(.alreadyDeleted), removedAttachment: nil)
        }
        guard withinWindow(row: row, now: now) else {
            return DeleteResult(outcome: .ignored(.outsideWindow), removedAttachment: nil)
        }
        let removed = row.attachment
        log[idx].tombstone(at: now)
        return DeleteResult(outcome: .applied, removedAttachment: removed)
    }

    /// `reactor` is the sender's 33-byte identity, or empty for the local user.
    static func applyReaction(
        target: Data,
        emoji: String?,
        reactor: Data,
        in log: inout [PersistedMessage],
        now: Date,
    ) -> MessageActionOutcome {
        // Prefer the oldest row, which is never a later row that merely
        // reuses an id a peer could choose for its own messages.
        guard let idx = locate(target: target, in: log, where: { _ in true }) else {
            return .ignored(.unknownTarget)
        }
        guard log[idx].deletedAt == nil else { return .ignored(.alreadyDeleted) }
        var reactions = log[idx].reactions.filter { $0.reactor != reactor }
        if let emoji {
            guard MessageActionCodec.isValidReactionEmoji(emoji) else { return .ignored(.invalid) }
            guard reactions.count < MessageActionLimits.maxReactionsPerMessage else {
                return .ignored(.invalid)
            }
            reactions.append(MessageReaction(reactor: reactor, emoji: emoji, at: now))
        }
        log[idx].reactions = reactions
        return .applied
    }

    static func withinWindow(row: PersistedMessage, now: Date) -> Bool {
        let age = now.timeIntervalSince(row.timestamp)
        return age <= MessageActionLimits.editDeleteWindow
    }

    /// Whether the local user may still offer edit or delete for everyone on `row`.
    static func canEditOrDeleteOwn(_ row: PersistedMessage, now: Date) -> Bool {
        row.side == .me && row.kind != .system && row.deletedAt == nil && withinWindow(row: row, now: now)
    }
}

// MARK: - One entry point for both directions

enum MessageActionActor {
    /// The local user acting on their own messages.
    case local
    /// An authenticated remote sender. `inGroup` says authorship is the
    /// row's `senderPeerId`; in a 1:1 chat every `.peer` row is theirs.
    case peer(identity: Data, inGroup: Bool)
}

struct MessageActionResult {
    var outcome: MessageActionOutcome
    /// The row that changed (when `outcome == .applied`).
    var changedRowId: UUID? = nil
    /// Attachment whose bytes the caller must erase from the sandbox.
    var removedAttachment: AttachmentInfo? = nil
}

extension MessageActionRules {
    /// Apply an edit, delete or reaction to `log` on behalf of `actor`.
    /// Replies create rows and are not handled here.
    static func apply(
        _ action: MessageAction,
        to log: inout [PersistedMessage],
        actor: MessageActionActor,
        now: Date,
    ) -> MessageActionResult {
        let isAuthor: (PersistedMessage) -> Bool
        let reactor: Data
        switch actor {
        case .local:
            isAuthor = { $0.side == .me }
            reactor = Data()
        case .peer(let identity, let inGroup):
            isAuthor = inGroup
                ? { $0.side == .peer && $0.senderPeerId == identity }
                : { $0.side == .peer }
            reactor = identity
        }
        switch action {
        case .reply:
            return MessageActionResult(outcome: .ignored(.invalid))
        case .edit(let target, let text):
            let idx = locate(target: target, in: log, where: isAuthor)
            let out = applyEdit(target: target, newText: text, in: &log, now: now, isAuthor: isAuthor)
            return MessageActionResult(outcome: out, changedRowId: out == .applied ? idx.map { log[$0].id } : nil)
        case .deleteForEveryone(let target):
            let idx = locate(target: target, in: log, where: isAuthor)
            let r = applyDelete(target: target, in: &log, now: now, isAuthor: isAuthor)
            return MessageActionResult(
                outcome: r.outcome,
                changedRowId: r.outcome == .applied ? idx.map { log[$0].id } : nil,
                removedAttachment: r.removedAttachment,
            )
        case .reaction(let target, let emoji):
            let idx = locate(target: target, in: log, where: { _ in true })
            let out = applyReaction(target: target, emoji: emoji, reactor: reactor, in: &log, now: now)
            return MessageActionResult(outcome: out, changedRowId: out == .applied ? idx.map { log[$0].id } : nil)
        }
    }
}

extension PersistedMessage {
    /// Replace the content with a tombstone. Keeps id, side, timestamp,
    /// message id and group fields so acks and later references still work.
    mutating func tombstone(at date: Date) {
        text = ""
        attachment = nil
        replyTo = nil
        reactions = []
        editedAt = nil
        deletedAt = date
    }
}
