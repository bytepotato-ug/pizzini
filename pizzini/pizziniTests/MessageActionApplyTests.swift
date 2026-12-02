import Foundation
import Testing
@testable import pizzini

private func id(_ b: UInt8) -> Data { Data(repeating: b, count: 16) }

@Suite("MessageActionRules.apply, quotes and search")
struct MessageActionApplyTests {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)
    private let alice = Data(repeating: 0xA1, count: 33)
    private let bob = Data(repeating: 0xB2, count: 33)

    @Test("1:1: a peer actor reaches only peer rows; local actor only my rows")
    func actors() {
        var log = [
            PersistedMessage(side: .me, text: "mine", kind: .whisper, bytes: 1, timestamp: now, messageId: id(1)),
            PersistedMessage(side: .peer, text: "theirs", kind: .whisper, bytes: 1, timestamp: now, messageId: id(2)),
        ]
        #expect(MessageActionRules.apply(.edit(target: id(1), text: "x"), to: &log, actor: .peer(identity: alice, inGroup: false), now: now).outcome == .ignored(.unknownTarget))
        #expect(MessageActionRules.apply(.edit(target: id(2), text: "x"), to: &log, actor: .local, now: now).outcome == .ignored(.unknownTarget))
        let ok = MessageActionRules.apply(.edit(target: id(2), text: "fixed"), to: &log, actor: .peer(identity: alice, inGroup: false), now: now)
        #expect(ok.outcome == .applied && ok.changedRowId == log[1].id && log[1].text == "fixed")
        let mine = MessageActionRules.apply(.deleteForEveryone(target: id(1)), to: &log, actor: .local, now: now)
        #expect(mine.outcome == .applied && log[0].deletedAt != nil)
        // A reply is never an in-place action.
        #expect(MessageActionRules.apply(.reply(target: id(1), text: "x"), to: &log, actor: .local, now: now).outcome == .ignored(.invalid))
    }

    @Test("group: edit from a member never reaches another member's row, reactions are per reactor")
    func groupActors() {
        var a = PersistedMessage(side: .peer, text: "alice says", kind: .whisper, bytes: 1, timestamp: now, messageId: id(0x31), senderPeerId: alice)
        a.refId = id(0x41)
        var b = PersistedMessage(side: .peer, text: "bob says", kind: .whisper, bytes: 1, timestamp: now, messageId: id(0x32), senderPeerId: bob)
        b.refId = id(0x42)
        var log = [a, b]
        // Bob tries to edit and delete Alice's message.
        #expect(MessageActionRules.apply(.edit(target: id(0x41), text: "hacked"), to: &log, actor: .peer(identity: bob, inGroup: true), now: now).outcome == .ignored(.unknownTarget))
        #expect(MessageActionRules.apply(.deleteForEveryone(target: id(0x41)), to: &log, actor: .peer(identity: bob, inGroup: true), now: now).outcome == .ignored(.unknownTarget))
        #expect(log[0].text == "alice says" && log[0].deletedAt == nil)
        // Bob reacts twice (newest wins), I react once.
        _ = MessageActionRules.apply(.reaction(target: id(0x41), emoji: "👍"), to: &log, actor: .peer(identity: bob, inGroup: true), now: now)
        _ = MessageActionRules.apply(.reaction(target: id(0x41), emoji: "❤️"), to: &log, actor: .peer(identity: bob, inGroup: true), now: now)
        _ = MessageActionRules.apply(.reaction(target: id(0x41), emoji: "👍"), to: &log, actor: .local, now: now)
        #expect(log[0].reactions.count == 2)
        #expect(log[0].reactions.first { $0.reactor == bob }?.emoji == "❤️")
        #expect(log[0].reactions.first { $0.isMine }?.emoji == "👍")
    }

    @Test("reply quote: found, missing, deleted, attachment and long text")
    func quotes() {
        let t = PersistedMessage(side: .peer, text: "original text", kind: .whisper, bytes: 1, messageId: id(7))
        let name: (PersistedMessage) -> String = { $0.side == .me ? "You" : "Ann" }
        #expect(ReplyQuoteResolver.resolve(id(7), in: [t], authorName: name) == ReplyQuote(author: "Ann", text: "original text"))
        #expect(ReplyQuoteResolver.resolve(id(8), in: [t], authorName: name).text == nil)
        var gone = t
        gone.tombstone(at: now)
        #expect(ReplyQuoteResolver.resolve(id(7), in: [gone], authorName: name).text == nil)
        let long = PersistedMessage(side: .me, text: String(repeating: "a", count: 500), kind: .whisper, bytes: 1, messageId: id(9))
        let q = ReplyQuoteResolver.resolve(id(9), in: [long], authorName: name)
        #expect((q.text?.count ?? 0) <= ReplyQuoteResolver.maxQuoteCharacters + 1)
        let info = AttachmentInfo(attachmentId: id(5), filename: "report.pdf", byteSize: 1, mime: "application/pdf", tier: .authorLeakingDoc, sandboxRelativePath: nil, isInbound: true)
        let att = PersistedMessage(side: .peer, text: "", kind: .attachment, bytes: 1, attachment: info)
        #expect(ReplyQuoteResolver.resolve(id(5), in: [att], authorName: name).text == "report.pdf")
    }

    @Test("search indexes edited text and never deleted text")
    func search() {
        let edited = PersistedMessage(side: .peer, text: "meet at noon", kind: .whisper, bytes: 1, timestamp: now, messageId: id(1))
        let deleted = PersistedMessage(side: .peer, text: "secret plan", kind: .whisper, bytes: 1, timestamp: now, messageId: id(2))
        var log = [edited, deleted]
        #expect(ChatSearch.findIDs(in: log, query: "noon").count == 1)
        _ = MessageActionRules.apply(.edit(target: id(1), text: "meet at three"), to: &log, actor: .peer(identity: alice, inGroup: false), now: now)
        _ = MessageActionRules.apply(.deleteForEveryone(target: id(2)), to: &log, actor: .peer(identity: alice, inGroup: false), now: now)
        #expect(ChatSearch.findIDs(in: log, query: "noon").isEmpty)
        #expect(ChatSearch.findIDs(in: log, query: "three").count == 1)
        #expect(ChatSearch.findIDs(in: log, query: "secret").isEmpty)
        // Even a stale copy whose text was not cleared is not searchable once marked deleted.
        var stale = PersistedMessage(side: .peer, text: "secret plan", kind: .whisper, bytes: 1, messageId: id(3))
        stale.deletedAt = now
        #expect(ChatSearch.findIDs(in: [stale], query: "secret").isEmpty)
    }
}
