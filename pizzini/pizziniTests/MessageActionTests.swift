import Foundation
import Testing
import PizziniCryptoCore
@testable import pizzini

private func id(_ b: UInt8) -> Data { Data(repeating: b, count: 16) }
/// An 8-byte big-endian `sent_at_ms` (2026-12-02T00:00:00Z).
private let stampMs: UInt64 = 1_796_169_600_000
private let st = withUnsafeBytes(of: stampMs.bigEndian) { Data($0) }

@Suite("MessageActionCodec")
struct MessageActionCodecTests {
    @Test("kind bytes are pinned")
    func kindBytes() {
        #expect(RelayClient.InnerEnvelopeKind.reply.rawValue == 0x0D)
        #expect(RelayClient.InnerEnvelopeKind.edit.rawValue == 0x0E)
        #expect(RelayClient.InnerEnvelopeKind.deleteForEveryone.rawValue == 0x0F)
        #expect(RelayClient.InnerEnvelopeKind.reaction.rawValue == 0x10)
        #expect(RelayClient.InnerEnvelopeKind.groupAction.rawValue == 0x11)
    }

    @Test("reply and edit round-trip with exact layout")
    func replyEditRoundTrip() throws {
        let reply = MessageAction.reply(target: id(1), text: "héllo")
        let inner = try MessageActionCodec.encodeInner(reply, sentAtMs: stampMs)
        #expect(inner.first == 0x0D)
        #expect(inner.dropFirst().prefix(16) == id(1))
        #expect(Data(inner.dropFirst(17).prefix(8)) == st)
        #expect(Data(inner.dropFirst(25)) == Data("héllo".utf8))
        let decoded = try MessageActionCodec.decodeStamped(kind: 0x0D, body: inner.dropFirst())
        #expect(decoded.action == reply)
        #expect(decoded.sentAtMs == stampMs)

        let edit = MessageAction.edit(target: id(2), text: "new")
        let e = try MessageActionCodec.encodeInner(edit)
        #expect(e.first == 0x0E)
        #expect(try MessageActionCodec.decode(kind: 0x0E, body: e.dropFirst()) == edit)
    }

    @Test("delete is exactly the target")
    func deleteLayout() throws {
        let d = MessageAction.deleteForEveryone(target: id(3))
        let inner = try MessageActionCodec.encodeInner(d, sentAtMs: stampMs)
        #expect(inner == Data([0x0F]) + id(3) + st)
        #expect(try MessageActionCodec.decode(kind: 0x0F, body: id(3) + st) == d)
        #expect(throws: MessageActionCodecError.trailingBytes) {
            _ = try MessageActionCodec.decode(kind: 0x0F, body: id(3) + st + Data([0]))
        }
    }

    @Test("reaction layout, removal and emoji limits")
    func reactionLayout() throws {
        let r = MessageAction.reaction(target: id(4), emoji: "👍")
        let inner = try MessageActionCodec.encodeInner(r, sentAtMs: stampMs)
        #expect(inner[0] == 0x10)
        #expect(inner[25] == 4)
        #expect(try MessageActionCodec.decode(kind: 0x10, body: inner.dropFirst()) == r)

        let rm = MessageAction.reaction(target: id(4), emoji: nil)
        let rmInner = try MessageActionCodec.encodeInner(rm, sentAtMs: stampMs)
        #expect(rmInner.count == 1 + 16 + 8 + 1 && rmInner.last == 0)
        #expect(try MessageActionCodec.decode(kind: 0x10, body: rmInner.dropFirst()) == rm)
    }

    @Test("malformed input is rejected, never crashes")
    func malformed() {
        // too short for a target
        #expect(throws: MessageActionCodecError.tooShort) {
            _ = try MessageActionCodec.decode(kind: 0x0D, body: Data(repeating: 1, count: 15))
        }
        // target but no timestamp
        #expect(throws: MessageActionCodecError.tooShort) {
            _ = try MessageActionCodec.decode(kind: 0x0D, body: id(1))
        }
        #expect(throws: MessageActionCodecError.tooShort) {
            _ = try MessageActionCodec.decode(kind: 0x0F, body: id(1) + Data([0, 0, 0]))
        }
        // reply without text
        #expect(throws: MessageActionCodecError.emptyText) {
            _ = try MessageActionCodec.decode(kind: 0x0D, body: id(1) + st)
        }
        // whitespace only
        #expect(throws: MessageActionCodecError.emptyText) {
            _ = try MessageActionCodec.decode(kind: 0x0E, body: id(1) + st + Data("  \n".utf8))
        }
        // invalid UTF-8
        #expect(throws: MessageActionCodecError.invalidUTF8) {
            _ = try MessageActionCodec.decode(kind: 0x0D, body: id(1) + st + Data([0xFF, 0xFE]))
        }
        // reaction: missing length byte
        #expect(throws: MessageActionCodecError.tooShort) {
            _ = try MessageActionCodec.decode(kind: 0x10, body: id(1) + st)
        }
        // reaction: length does not match
        #expect(throws: MessageActionCodecError.lengthMismatch) {
            _ = try MessageActionCodec.decode(kind: 0x10, body: id(1) + st + Data([4]) + Data("👍".utf8) + Data([0]))
        }
        #expect(throws: MessageActionCodecError.lengthMismatch) {
            _ = try MessageActionCodec.decode(kind: 0x10, body: id(1) + st + Data([8]) + Data("👍".utf8))
        }
        // reaction: removal with trailing bytes
        #expect(throws: MessageActionCodecError.lengthMismatch) {
            _ = try MessageActionCodec.decode(kind: 0x10, body: id(1) + st + Data([0, 0x41]))
        }
        // not an action kind
        #expect(throws: MessageActionCodecError.wrongKind) {
            _ = try MessageActionCodec.decode(kind: 0x01, body: id(1) + st)
        }
    }

    @Test("text length limit on both sides of the wire")
    func lengthLimits() throws {
        let ok = String(repeating: "a", count: MessageActionLimits.maxTextBytes)
        _ = try MessageActionCodec.encodeBody(.reply(target: id(1), text: ok))
        let tooLong = ok + "a"
        #expect(throws: MessageActionCodecError.textTooLong) {
            _ = try MessageActionCodec.encodeBody(.edit(target: id(1), text: tooLong))
        }
        #expect(throws: MessageActionCodecError.textTooLong) {
            _ = try MessageActionCodec.decode(kind: 0x0E, body: id(1) + st + Data(tooLong.utf8))
        }
        #expect(throws: MessageActionCodecError.badTargetLength) {
            _ = try MessageActionCodec.encodeBody(.deleteForEveryone(target: Data(count: 15)))
        }
        #expect(throws: MessageActionCodecError.emptyText) {
            _ = try MessageActionCodec.encodeBody(.reply(target: id(1), text: ""))
        }
    }

    @Test("emoji validation: one grapheme cluster, 32 bytes, emoji only")
    func emojiValidation() {
        for good in ["👍", "❤️", "😂", "👨‍👩‍👧‍👦", "👍🏽", "🇩🇪", "1️⃣", "🏴󠁧󠁢󠁥󠁮󠁧󠁿"] {
            #expect(MessageActionCodec.isValidReactionEmoji(good), "\(good)")
        }
        for bad in ["", "a", "ab", "👍👍", "1", "#", "\u{202E}", "\n", "x\u{0301}", " ", "\u{200D}", "👍\u{202E}"] {
            #expect(!MessageActionCodec.isValidReactionEmoji(bad), "\(bad.unicodeScalars.map(\.value))")
        }
        // A single cluster that exceeds 32 bytes (many joined people).
        let huge = Array(repeating: "👨", count: 10).joined(separator: "\u{200D}")
        #expect(huge.count == 1 && huge.utf8.count > 32)
        #expect(!MessageActionCodec.isValidReactionEmoji(huge))
    }

    @Test("group plaintext tag: round trip, version and action checks")
    func groupTag() throws {
        let actions: [MessageAction] = [
            .reply(target: id(1), text: "hi"),
            .edit(target: id(2), text: "yo"),
            .deleteForEveryone(target: id(3)),
            .reaction(target: id(4), emoji: "🔥"),
            .reaction(target: id(4), emoji: nil),
        ]
        for a in actions {
            let p = try MessageActionCodec.encodeGroupPlaintext(a)
            #expect(p[0] == 0x01)
            #expect(try MessageActionCodec.decodeGroupPlaintext(p) == a)
        }
        var p = try MessageActionCodec.encodeGroupPlaintext(actions[0])
        p[0] = 0x02
        #expect(throws: MessageActionCodecError.unsupportedVersion(2)) {
            _ = try MessageActionCodec.decodeGroupPlaintext(p)
        }
        var q = try MessageActionCodec.encodeGroupPlaintext(actions[0])
        q[1] = 9
        #expect(throws: MessageActionCodecError.unknownAction(9)) {
            _ = try MessageActionCodec.decodeGroupPlaintext(q)
        }
        #expect(throws: MessageActionCodecError.tooShort) {
            _ = try MessageActionCodec.decodeGroupPlaintext(Data([1]))
        }
    }

    @Test("group reference id is deterministic and binds group, sender and ciphertext")
    func groupRef() {
        let g = id(9), s = Data(repeating: 7, count: 33), c = Data("ciphertext".utf8)
        let a = MessageActionCodec.groupReferenceId(groupId: g, senderIdentity: s, senderKeyMessage: c)
        #expect(a.count == 16)
        #expect(a == MessageActionCodec.groupReferenceId(groupId: g, senderIdentity: s, senderKeyMessage: c))
        #expect(a != MessageActionCodec.groupReferenceId(groupId: id(8), senderIdentity: s, senderKeyMessage: c))
        #expect(a != MessageActionCodec.groupReferenceId(groupId: g, senderIdentity: Data(repeating: 6, count: 33), senderKeyMessage: c))
        #expect(a != MessageActionCodec.groupReferenceId(groupId: g, senderIdentity: s, senderKeyMessage: c + Data([0])))
    }
}

@Suite("MessageActionRules")
struct MessageActionRulesTests {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    private func peerRow(_ text: String, mid: UInt8, age: TimeInterval = 60) -> PersistedMessage {
        PersistedMessage(side: .peer, text: text, kind: .whisper, bytes: 1,
                         timestamp: now.addingTimeInterval(-age), messageId: id(mid))
    }
    private func myRow(_ text: String, mid: UInt8, age: TimeInterval = 60) -> PersistedMessage {
        PersistedMessage(side: .me, text: text, kind: .whisper, bytes: 1,
                         timestamp: now.addingTimeInterval(-age), messageId: id(mid))
    }
    private let fromPeer: (PersistedMessage) -> Bool = { $0.side == .peer }

    @Test("edit by the author replaces the text and marks it edited")
    func editOK() {
        var log = [peerRow("old", mid: 1)]
        let r = MessageActionRules.applyEdit(target: id(1), newText: "new", in: &log, now: now, isAuthor: fromPeer)
        #expect(r == .applied)
        #expect(log[0].text == "new")
        #expect(log[0].editedAt == now)
    }

    @Test("edit cannot touch a message the sender did not author")
    func editWrongAuthor() {
        // The peer names MY message id: it must look like an unknown target.
        var log = [myRow("mine", mid: 1)]
        let r = MessageActionRules.applyEdit(target: id(1), newText: "pwned", in: &log, now: now, isAuthor: fromPeer)
        #expect(r == .ignored(.unknownTarget))
        #expect(log[0].text == "mine" && log[0].editedAt == nil)
    }

    @Test("delete cannot touch a message the sender did not author")
    func deleteWrongAuthor() {
        var log = [myRow("mine", mid: 1)]
        let r = MessageActionRules.applyDelete(target: id(1), in: &log, now: now, isAuthor: fromPeer)
        #expect(r.outcome == .ignored(.unknownTarget))
        #expect(log[0].deletedAt == nil && log[0].text == "mine")
    }

    @Test("a peer reusing my message id for its own row cannot redirect an edit onto my row")
    func collidingIds() {
        var log = [myRow("mine", mid: 1), peerRow("theirs", mid: 1)]
        _ = MessageActionRules.applyEdit(target: id(1), newText: "edited", in: &log, now: now, isAuthor: fromPeer)
        #expect(log[0].text == "mine")
        #expect(log[1].text == "edited")
    }

    @Test("group rows: author is the sender-key sender, not any member")
    func groupAuthors() {
        let alice = Data(repeating: 0xA1, count: 33), bob = Data(repeating: 0xB2, count: 33)
        var rowA = PersistedMessage(side: .peer, text: "from alice", kind: .whisper, bytes: 1,
                                    timestamp: now.addingTimeInterval(-5), messageId: id(0x55),
                                    senderPeerId: alice)
        rowA.refId = id(7)
        var log = [rowA]
        let asBob: (PersistedMessage) -> Bool = { $0.side == .peer && $0.senderPeerId == bob }
        #expect(MessageActionRules.applyEdit(target: id(7), newText: "x", in: &log, now: now, isAuthor: asBob) == .ignored(.unknownTarget))
        #expect(MessageActionRules.applyDelete(target: id(7), in: &log, now: now, isAuthor: asBob).outcome == .ignored(.unknownTarget))
        // The pairwise leg id of a group row is not a group reference.
        let asAlice: (PersistedMessage) -> Bool = { $0.side == .peer && $0.senderPeerId == alice }
        #expect(MessageActionRules.applyEdit(target: id(0x55), newText: "x", in: &log, now: now, isAuthor: asAlice) == .ignored(.unknownTarget))
        #expect(MessageActionRules.applyEdit(target: id(7), newText: "ok", in: &log, now: now, isAuthor: asAlice) == .applied)
        #expect(log[0].text == "ok")
    }

    @Test("unknown target is ignored and changes nothing")
    func unknownTarget() {
        var log = [peerRow("a", mid: 1)]
        let before = log
        #expect(MessageActionRules.applyEdit(target: id(9), newText: "z", in: &log, now: now, isAuthor: fromPeer) == .ignored(.unknownTarget))
        #expect(MessageActionRules.applyDelete(target: id(9), in: &log, now: now, isAuthor: fromPeer).outcome == .ignored(.unknownTarget))
        #expect(MessageActionRules.applyReaction(target: id(9), emoji: "👍", reactor: Data(repeating: 1, count: 33), in: &log, now: now) == .ignored(.unknownTarget))
        #expect(MessageActionRules.applyEdit(target: Data(count: 3), newText: "z", in: &log, now: now, isAuthor: fromPeer) == .ignored(.unknownTarget))
        #expect(log.map(\.text) == before.map(\.text) && log[0].reactions.isEmpty)
    }

    @Test("edit and delete are refused after 48 hours, accepted just inside")
    func window() {
        let limit = MessageActionLimits.editDeleteWindow
        var log = [peerRow("old", mid: 1, age: limit + 1), peerRow("edge", mid: 2, age: limit - 1)]
        #expect(MessageActionRules.applyEdit(target: id(1), newText: "x", in: &log, now: now, isAuthor: fromPeer) == .ignored(.outsideWindow))
        #expect(MessageActionRules.applyDelete(target: id(1), in: &log, now: now, isAuthor: fromPeer).outcome == .ignored(.outsideWindow))
        #expect(log[0].text == "old" && log[0].deletedAt == nil)
        #expect(MessageActionRules.applyEdit(target: id(2), newText: "x", in: &log, now: now, isAuthor: fromPeer) == .applied)
        #expect(limit == 48 * 3600)
    }

    @Test("delete leaves a tombstone, returns the attachment, drops reactions and reply link")
    func deleteTombstone() {
        let info = AttachmentInfo(attachmentId: id(5), filename: "voice-note.caf", byteSize: 10,
                                  mime: "audio/opus", tier: .textFamily, sandboxRelativePath: "in/5/voice-note.caf", isInbound: true)
        var row = PersistedMessage(side: .peer, text: "", kind: .attachment, bytes: 10,
                                   timestamp: now.addingTimeInterval(-10), attachment: info)
        row.reactions = [MessageReaction(reactor: Data(), emoji: "👍", at: now)]
        row.replyTo = id(1)
        var log = [row]
        let r = MessageActionRules.applyDelete(target: id(5), in: &log, now: now, isAuthor: fromPeer)
        #expect(r.outcome == .applied)
        #expect(r.removedAttachment?.sandboxRelativePath == "in/5/voice-note.caf")
        #expect(log[0].deletedAt == now && log[0].attachment == nil)
        #expect(log[0].text.isEmpty && log[0].reactions.isEmpty && log[0].replyTo == nil)
    }

    @Test("duplicate delete and edit-after-delete never resurrect or re-apply")
    func duplicates() {
        var log = [peerRow("hello", mid: 1)]
        #expect(MessageActionRules.applyDelete(target: id(1), in: &log, now: now, isAuthor: fromPeer).outcome == .applied)
        #expect(MessageActionRules.applyDelete(target: id(1), in: &log, now: now, isAuthor: fromPeer).outcome == .ignored(.alreadyDeleted))
        #expect(MessageActionRules.applyEdit(target: id(1), newText: "back", in: &log, now: now, isAuthor: fromPeer) == .ignored(.alreadyDeleted))
        #expect(MessageActionRules.applyReaction(target: id(1), emoji: "👍", reactor: Data(repeating: 1, count: 33), in: &log, now: now) == .ignored(.alreadyDeleted))
        #expect(log[0].text.isEmpty && log[0].reactions.isEmpty)
        // Applying the same edit twice is idempotent.
        var log2 = [peerRow("a", mid: 2)]
        _ = MessageActionRules.applyEdit(target: id(2), newText: "b", in: &log2, now: now, isAuthor: fromPeer)
        _ = MessageActionRules.applyEdit(target: id(2), newText: "b", in: &log2, now: now, isAuthor: fromPeer)
        #expect(log2[0].text == "b")
    }

    @Test("attachments and system rows cannot be edited")
    func notEditable() {
        let info = AttachmentInfo(attachmentId: id(5), filename: "a.txt", byteSize: 1, mime: "text/plain",
                                  tier: .textFamily, sandboxRelativePath: nil, isInbound: true)
        var log = [PersistedMessage(side: .peer, text: "", kind: .attachment, bytes: 1, timestamp: now, attachment: info)]
        #expect(MessageActionRules.applyEdit(target: id(5), newText: "x", in: &log, now: now, isAuthor: fromPeer) == .ignored(.notEditable))
        var sys = [PersistedMessage(side: .peer, text: "sys", kind: .system, bytes: 0, timestamp: now, messageId: id(6))]
        #expect(MessageActionRules.applyEdit(target: id(6), newText: "x", in: &sys, now: now, isAuthor: fromPeer) == .ignored(.unknownTarget))
    }

    @Test("empty or oversized edit text is ignored by the rules too")
    func editInvalidText() {
        var log = [peerRow("keep", mid: 1)]
        #expect(MessageActionRules.applyEdit(target: id(1), newText: "  ", in: &log, now: now, isAuthor: fromPeer) == .ignored(.invalid))
        let big = String(repeating: "a", count: MessageActionLimits.maxTextBytes + 1)
        #expect(MessageActionRules.applyEdit(target: id(1), newText: big, in: &log, now: now, isAuthor: fromPeer) == .ignored(.invalid))
        #expect(log[0].text == "keep")
    }

    @Test("reactions: one per reactor, newest wins, removal works, either author's message")
    func reactions() {
        let alice = Data(repeating: 0xA1, count: 33)
        var log = [myRow("mine", mid: 1), peerRow("theirs", mid: 2)]
        #expect(MessageActionRules.applyReaction(target: id(1), emoji: "👍", reactor: alice, in: &log, now: now) == .applied)
        #expect(MessageActionRules.applyReaction(target: id(1), emoji: "❤️", reactor: alice, in: &log, now: now.addingTimeInterval(1)) == .applied)
        #expect(MessageActionRules.applyReaction(target: id(1), emoji: "🔥", reactor: Data(), in: &log, now: now) == .applied)
        #expect(log[0].reactions.count == 2)
        #expect(log[0].reactions.first { $0.reactor == alice }?.emoji == "❤️")
        // Removing at an older time than the current reaction is stale.
        #expect(MessageActionRules.applyReaction(target: id(1), emoji: nil, reactor: alice, in: &log, now: now) == .ignored(.stale))
        #expect(MessageActionRules.applyReaction(target: id(1), emoji: nil, reactor: alice, in: &log, now: now.addingTimeInterval(2)) == .applied)
        #expect(log[0].reactions.visible.map(\.emoji) == ["🔥"])
        #expect(MessageActionRules.applyReaction(target: id(2), emoji: "👍", reactor: alice, in: &log, now: now) == .applied)
        #expect(log[1].reactions.count == 1)
        // Invalid emoji never lands.
        #expect(MessageActionRules.applyReaction(target: id(2), emoji: "abc", reactor: alice, in: &log, now: now) == .ignored(.invalid))
    }

    @Test("a reaction does not depend on the 48 hour window")
    func reactionOld() {
        var log = [peerRow("old", mid: 1, age: 30 * 24 * 3600)]
        #expect(MessageActionRules.applyReaction(target: id(1), emoji: "👍", reactor: Data(), in: &log, now: now) == .applied)
    }

    @Test("own edit and delete are offered only inside the window and only on own rows")
    func ownOffer() {
        #expect(MessageActionRules.canEditOrDeleteOwn(myRow("x", mid: 1, age: 10), now: now))
        #expect(!MessageActionRules.canEditOrDeleteOwn(myRow("x", mid: 1, age: MessageActionLimits.editDeleteWindow + 5), now: now))
        #expect(!MessageActionRules.canEditOrDeleteOwn(peerRow("x", mid: 1), now: now))
        var deleted = myRow("x", mid: 1); deleted.tombstone(at: now)
        #expect(!MessageActionRules.canEditOrDeleteOwn(deleted, now: now))
    }

    @Test("reference ids: 1:1 uses message id, group uses ref id, attachments use attachment id")
    func referenceIds() {
        #expect(MessageActionRules.referenceId(of: myRow("x", mid: 3)) == id(3))
        var g = PersistedMessage(side: .me, text: "x", kind: .whisper, bytes: 1, groupMessageId: id(1), refId: id(4))
        #expect(MessageActionRules.referenceId(of: g) == id(4))
        g.refId = nil
        #expect(MessageActionRules.referenceId(of: g) == nil)
        let info = AttachmentInfo(attachmentId: id(5), filename: "a", byteSize: 1, mime: "x", tier: .textFamily, sandboxRelativePath: nil, isInbound: false)
        let att = PersistedMessage(side: .me, text: "", kind: .attachment, bytes: 1, attachment: info)
        #expect(MessageActionRules.referenceId(of: att) == id(5))
    }
}
