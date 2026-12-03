import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// Wire formats of the own-device sync (docs/PROTOCOL.md 11.9): `accountSync`
/// (0x16) and the widened `sentTranscript` (0x14).
@Suite("Own-device sync: accountSync codec and transcript kinds")
struct AccountSyncCodecTests {
    private let me = Data(repeating: 0xA1, count: 33)
    private let group = Data(repeating: 0x47, count: 16)
    private let ref = Data((0..<16).map { UInt8($0) })

    private func roundTrip(_ change: AccountSync.Change, stamp: UInt64 = 1_800_000_000_123) {
        let s = AccountSync(stampMillis: stamp, change: change)
        let bytes = s.encode()
        #expect(AccountSync.decode(bytes) == s, "\(change)")
        // No byte may be appended or missing.
        #expect(AccountSync.decode(bytes + Data([0])) == nil, "trailing byte after \(change)")
        for cut in 1..<min(bytes.count, 12) { #expect(AccountSync.decode(bytes.dropLast(cut)) == nil, "cut \(cut) of \(change)") }
    }

    @Test("every change round-trips with exactly one encoding")
    func roundTrips() {
        roundTrip(.chatCleared(scope: me))
        roundTrip(.chatCleared(scope: group))
        roundTrip(.messageRemoved(scope: me, reference: ref))
        roundTrip(.messageRemoved(scope: group, reference: ref))
        roundTrip(.blockChanged(identity: me, blocked: true))
        roundTrip(.blockChanged(identity: me, blocked: false))
        roundTrip(.contactAdded(identity: me, source: 1, addedAtMillis: 1_700_000_000_000, name: "Zoë", deviceList: Data()))
        roundTrip(.contactAdded(identity: me, source: 0, addedAtMillis: 1, name: "Ana", deviceList: Data(repeating: 7, count: 300)))
        roundTrip(.contactChanged(.init(identity: me, verifiedAtMillis: 5, mutedAtMillis: 0, ttlSeconds: 86_400, receiptsMode: 2, name: "Max")))
        roundTrip(.contactRemoved(identity: me))
        roundTrip(.groupDecision(groupId: group, decision: .accepted))
        roundTrip(.groupDecision(groupId: group, decision: .declined))
        roundTrip(.groupDecision(groupId: group, decision: .left))
        // Explicit labels and types: Xcode 26 does not infer UInt8 for the bare literal inside the tuple.
        roundTrip(.settings([(key: AccountSync.SettingKey.defaultReadReceipts.rawValue, value: UInt8(1))]))
    }

    @Test("the strict decoder refuses version, type, lengths, ranges and text that do not fit")
    func malformed() {
        let good = AccountSync(stampMillis: 9, change: .blockChanged(identity: me, blocked: true)).encode()
        #expect(AccountSync.decode(good) != nil)
        var v = good; v[0] = 2
        #expect(AccountSync.decode(v) == nil, "unknown version")
        var t = good; t[1] = 0x7F
        #expect(AccountSync.decode(t) == nil, "unknown type")
        t[1] = 0x00
        #expect(AccountSync.decode(t) == nil, "type 0")
        #expect(AccountSync.decode(Data()) == nil)
        #expect(AccountSync.decode(Data([1])) == nil)

        // A flag that is not 0 or 1.
        var flag = good; flag[flag.count - 1] = 2
        #expect(AccountSync.decode(flag) == nil)

        // A scope that is neither a 33 byte identity nor a 16 byte group id.
        var odd = Data([1, 0x01]) + Data(count: 8) + Data([0, 20]) + Data(count: 20)
        #expect(AccountSync.decode(odd) == nil)
        odd = Data([1, 0x01]) + Data(count: 8) + Data([0xFF, 0xFF]) + Data(count: 40)
        #expect(AccountSync.decode(odd) == nil, "a declared length beyond the data")

        // A name that is not UTF-8, or a source or a mode out of range.
        var bad = AccountSync(stampMillis: 1, change: .contactChanged(.init(identity: me, verifiedAtMillis: 0, mutedAtMillis: 0, ttlSeconds: 60, receiptsMode: 0, name: "ab"))).encode()
        bad[bad.count - 2] = 0xFF; bad[bad.count - 1] = 0xFE
        #expect(AccountSync.decode(bad) == nil, "name bytes that are not UTF-8")
        var mode = AccountSync(stampMillis: 1, change: .contactChanged(.init(identity: me, verifiedAtMillis: 0, mutedAtMillis: 0, ttlSeconds: 60, receiptsMode: 0, name: "ab"))).encode()
        mode[1 + 1 + 8 + 33 + 8 + 8 + 4] = 3
        #expect(AccountSync.decode(mode) == nil, "receipts mode 3")
        var src = AccountSync(stampMillis: 1, change: .contactAdded(identity: me, source: 0, addedAtMillis: 1, name: "n", deviceList: Data())).encode()
        src[1 + 1 + 8 + 33] = 9
        #expect(AccountSync.decode(src) == nil, "contact source 9")

        // Decisions and settings.
        var decision = AccountSync(stampMillis: 1, change: .groupDecision(groupId: group, decision: .left)).encode()
        decision[decision.count - 1] = 4
        #expect(AccountSync.decode(decision) == nil)
        let head = Data([1, 0x08]) + Data(count: 8)
        #expect(AccountSync.decode(head + Data([0])) == nil, "no setting")
        #expect(AccountSync.decode(head + Data([1, 1, 2])) == nil, "read receipt default 2")
        #expect(AccountSync.decode(head + Data([1, 9, 1])) == nil, "unknown key")
        #expect(AccountSync.decode(head + Data([2, 1, 1, 1, 0])) == nil, "key twice")
        #expect(AccountSync.decode(head + Data([9]) + Data(repeating: 1, count: 18)) == nil, "more than eight")
    }

    @Test("a name or a list longer than the bounds is refused")
    func bounds() {
        let longName = String(repeating: "x", count: AccountSync.maximumNameBytes + 1)
        #expect(AccountSync.decode(AccountSync(stampMillis: 1, change: .contactChanged(.init(identity: me, verifiedAtMillis: 0, mutedAtMillis: 0, ttlSeconds: 60, receiptsMode: 0, name: longName))).encode()) == nil)
        #expect(AccountSync.decode(AccountSync(stampMillis: 1, change: .contactAdded(identity: me, source: 0, addedAtMillis: 1, name: "n", deviceList: Data(count: AccountSync.maximumListBytes + 1))).encode()) == nil)
        let maxName = String(repeating: "x", count: AccountSync.maximumNameBytes)
        #expect(AccountSync.decode(AccountSync(stampMillis: 1, change: .contactChanged(.init(identity: me, verifiedAtMillis: 0, mutedAtMillis: 0, ttlSeconds: 60, receiptsMode: 0, name: maxName))).encode()) != nil)
    }

    @Test("only the changes that replace a value are last-writer-wins, each per object")
    func writerKeys() {
        let other = Data(repeating: 0xB2, count: 33)
        func key(_ c: AccountSync.Change) -> String? { AccountSync(stampMillis: 1, change: c).lastWriterKey }
        #expect(key(.blockChanged(identity: me, blocked: true)) == key(.blockChanged(identity: me, blocked: false)))
        #expect(key(.blockChanged(identity: me, blocked: true)) != key(.blockChanged(identity: other, blocked: true)))
        #expect(key(.contactChanged(.init(identity: me, verifiedAtMillis: 0, mutedAtMillis: 0, ttlSeconds: 60, receiptsMode: 0, name: "a"))) != key(.blockChanged(identity: me, blocked: true)))
        #expect(key(.settings([(1, 1)])) == "settings")
        #expect(key(.chatCleared(scope: me)) == nil)
        #expect(key(.messageRemoved(scope: me, reference: ref)) == nil)
        #expect(key(.groupDecision(groupId: group, decision: .left)) == nil)
        #expect(key(.contactRemoved(identity: me)) == nil)
        #expect(key(.contactAdded(identity: me, source: 0, addedAtMillis: 1, name: "a", deviceList: Data())) == nil)
    }

    // MARK: Transcripts

    private let mid = Data((0..<16).map { UInt8(0x10 + $0) })

    @Test("a transcript carries chat, replies, edits, deletions, reactions and file chunks, to a contact or a group")
    func transcriptKinds() throws {
        let kinds: [Data] = [
            Data([0x01]) + Data("hi".utf8),
            try MessageActionCodec.encodeInner(.reply(target: ref, text: "re")),
            try MessageActionCodec.encodeInner(.edit(target: ref, text: "ed")),
            try MessageActionCodec.encodeInner(.deleteForEveryone(target: ref)),
            try MessageActionCodec.encodeInner(.reaction(target: ref, emoji: "👍")),
            try MessageActionCodec.encodeInner(.reaction(target: ref, emoji: nil)),
            Data([0x05]) + FileChunkEnvelope(attachmentId: mid, totalSize: 3, chunkIndex: 0, chunkCount: 1, mime: "audio/x-caf", filename: "voice.caf", chunkBytes: Data([1, 2, 3])).encode(),
        ]
        for scope in [me, group] {
            for inner in kinds {
                let t = SentTranscript(messageId: mid, sentAtMillis: 1_800_000_000_000, recipient: scope, inner: inner)
                #expect(SentTranscript.decode(t.encode()) == t)
            }
        }
    }

    @Test("a transcript still refuses every kind that could tunnel, including account syncs and group ciphertext")
    func transcriptRefuses() {
        for kind: UInt8 in [0x02, 0x04, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x00, 0xFF] {
            let t = SentTranscript(messageId: mid, sentAtMillis: 1, recipient: me, inner: Data([kind, 0, 0]))
            #expect(SentTranscript.decode(t.encode()) == nil, "kind \(kind)")
        }
    }

    @Test("a group message or action becomes the inner plaintext of the 1:1 form, nothing else does")
    func groupPlaintextToTranscript() throws {
        let text = Data("hello group".utf8)
        #expect(MessageActionCodec.transcriptInner(groupKind: .groupChat, groupPlaintext: text) == Data([0x01]) + text)
        let actions: [MessageAction] = [
            .reply(target: ref, text: "r"), .edit(target: ref, text: "e"), .deleteForEveryone(target: ref), .reaction(target: ref, emoji: "❤️"),
        ]
        for a in actions {
            let plaintext = try MessageActionCodec.encodeGroupPlaintext(a, sentAtMs: 77)
            let inner = try #require(MessageActionCodec.transcriptInner(groupKind: .groupAction, groupPlaintext: plaintext))
            // The same bytes the 1:1 form has, so the receiver needs one decoder.
            #expect(inner == (try MessageActionCodec.encodeInner(a, sentAtMs: 77)))
        }
        #expect(MessageActionCodec.transcriptInner(groupKind: .groupAction, groupPlaintext: Data([2, 1, 0])) == nil)
        #expect(MessageActionCodec.transcriptInner(groupKind: .groupAction, groupPlaintext: Data([1, 9, 0])) == nil)
        #expect(MessageActionCodec.transcriptInner(groupKind: .groupAction, groupPlaintext: Data([1])) == nil)
        #expect(MessageActionCodec.transcriptInner(groupKind: .groupFileChunk, groupPlaintext: text) == nil)
        #expect(MessageActionCodec.transcriptInner(groupKind: .chat, groupPlaintext: text) == nil)
    }

    @Test("scopes: 33 bytes are a contact, 16 a group, anything else nothing")
    func scopes() {
        #expect(SiblingScope(me) == .contact(me))
        #expect(SiblingScope(group) == .group(group))
        #expect(SiblingScope(Data(count: 20)) == nil)
        #expect(SiblingScope(Data()) == nil)
    }

    @Test("a read sync names a group as well as a contact")
    func readSyncGroup() {
        let s = ReadSync(scope: group, upToMessageId: Data(count: 16), readAtMillis: 5)
        #expect(ReadSync.decode(s.encode()) == s)
    }

    @Test("a group operation request round-trips for kinds 1 to 6, and the strict decoder refuses what is no request")
    func groupOpRequest() {
        let peer = Data(repeating: 0xB2, count: 33)
        let rid = Data(repeating: 0x33, count: 16)
        let kinds: [GroupOpKind] = [
            .create(name: "team", initialMembers: [
                GroupOpInitialMember(peerId: me, role: .admin, displayName: ""),
                GroupOpInitialMember(peerId: peer, role: .member, displayName: "B"),
            ]),
            .addMember(peerId: peer, role: .member, displayName: "B"),
            .removeMember(peerId: peer),
            .rename(newName: "x"),
            .promoteAdmin(peerId: peer),
            .demoteAdmin(peerId: peer),
        ]
        for kind in kinds {
            let s = AccountSync(stampMillis: 5, change: .groupOpRequest(groupId: group, requestId: rid, kind: kind))
            let bytes = s.encode()
            #expect(bytes[1] == 0x09)
            #expect(AccountSync.decode(bytes) == s)
            for cut in 0..<bytes.count { #expect(AccountSync.decode(bytes.prefix(cut)) == nil, "cut \(cut)") }
            #expect(AccountSync.decode(bytes + Data([0])) == nil)
        }
        // A rotation (kind 7) and kind 0 are no requests; a payload that does not belong to its kind is refused.
        let base = AccountSync(stampMillis: 5, change: .groupOpRequest(groupId: group, requestId: rid, kind: .removeMember(peerId: peer))).encode()
        let kindAt = 2 + 8 + 16 + 16
        var rot = base; rot[kindAt] = 0x07
        #expect(AccountSync.decode(rot) == nil)
        var zero = base; zero[kindAt] = 0x00
        #expect(AccountSync.decode(zero) == nil)
        var wrong = base; wrong[kindAt] = 0x04
        #expect(AccountSync.decode(wrong) == nil)
        // The request has no last writer key: it is applied once, by id.
        #expect(AccountSync(stampMillis: 5, change: .groupOpRequest(groupId: group, requestId: rid, kind: .rename(newName: "x"))).lastWriterKey == nil)
    }
}
