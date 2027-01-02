import Foundation
import Testing
@testable import pizzini

/// The chain head in front of every group text and action: codec, verdict, warning automaton, the receive step on a real
/// store, and the wiring of the send path (the full send needs relays and chains, so the order of its calls is read from
/// the source, like the other wiring checks of this target).
@MainActor
@Suite("Group chat head", .serialized)
struct GroupChatHeadTests {
    private func rep(_ b: UInt8) -> Data { Data(repeating: b, count: 32) }
    private let bob = Data(repeating: 0xB0, count: 33)
    private let carol = Data(repeating: 0xC0, count: 33)

    /// A group at epoch 3 with the digests of epochs 0 to 3 in the window.
    private func group() -> ChatGroup {
        var g = ChatGroup(
            id: Data(repeating: 0x42, count: 16), displayName: "g",
            members: [
                GroupMember(peerId: bob, displayName: "Bob", role: .member, joinedAtEpoch: 0, status: .active, addedBy: nil),
                GroupMember(peerId: carol, displayName: "Carol", role: .member, joinedAtEpoch: 0, status: .active, addedBy: nil),
            ],
            createdAt: Date(timeIntervalSince1970: 0), currentEpoch: 3, lastOpDigest: rep(0x13),
            pendingOps: [], log: [], lastSeenAt: nil, lastMessageAt: nil, myCurrentDistributionId: nil,
            memberDistributionIds: [:], sentSinceRotation: 0, lastRotatedAt: Date(timeIntervalSince1970: 0),
            mySkdmRecipients: [], recentOpDigests: [:],
        )
        for e in 0...3 { g.recordDigest(rep(UInt8(0x10 + e)), atEpoch: UInt64(e)) }
        g.undo.noteLost(rep(0x99))
        return g
    }

    private func note(_ g: inout ChatGroup, _ h: GroupChatHead, from sender: Data) -> Bool { g.noteHead(h, from: sender) }

    // MARK: codec

    @Test("the fixed codec vector: epoch 3, digest 0xAB times 32, text hi")
    func codecVector() throws {
        let wrapped = try #require(GroupChatHead.wrap(epoch: 3, lastOpDigest: rep(0xAB), plaintext: Data("hi".utf8)))
        let expected = Data([0xFF, 0x01]) + Data([0, 0, 0, 0, 0, 0, 0, 3]) + rep(0xAB) + Data([0x68, 0x69])
        #expect(wrapped == expected)
        #expect(wrapped.count == 44)
        let parsed = try #require(GroupChatHead.split(wrapped))
        #expect(parsed.head == GroupChatHead(epoch: 3, lastOpDigest: rep(0xAB)))
        #expect(parsed.rest == Data("hi".utf8))
    }

    @Test("a plaintext without a complete head of this version is refused")
    func malformedHeads() {
        #expect(GroupChatHead.split(Data("hi".utf8)) == nil)
        #expect(GroupChatHead.split(Data([0xFF, 0x01]) + Data(repeating: 0, count: 10)) == nil)
        #expect(GroupChatHead.split(Data([0xFF, 0x02]) + Data(repeating: 0, count: 40)) == nil)
        #expect(GroupChatHead.split(Data([0xFE, 0x01]) + Data(repeating: 0, count: 40)) == nil)
        #expect(GroupChatHead.split(Data([0xFF, 0x01]) + Data(repeating: 0, count: 39)) == nil)
        #expect(GroupChatHead.split(Data()) == nil)
        let exact = GroupChatHead.split(Data([0xFF, 0x01]) + Data(repeating: 0, count: 40))
        #expect(exact?.rest == Data())
        #expect(GroupChatHead.wrap(epoch: 1, lastOpDigest: Data(repeating: 1, count: 31), plaintext: Data()) == nil)
    }

    @Test("split works on a slice with a non-zero start index")
    func splitOnSlice() throws {
        let wrapped = try #require(GroupChatHead.wrap(epoch: .max, lastOpDigest: rep(1), plaintext: Data("x".utf8)))
        let slice = (Data([9, 9]) + wrapped).dropFirst(2)
        let parsed = try #require(GroupChatHead.split(slice))
        #expect(parsed.head.epoch == .max)
        #expect(parsed.rest == Data("x".utf8))
    }

    // MARK: verdict

    @Test("every row of the verdict table")
    func verdictTable() {
        let g = group()
        func v(_ e: UInt64, _ d: UInt8) -> GroupHeadVerdict { g.headVerdict(GroupChatHead(epoch: e, lastOpDigest: rep(d))) }
        #expect(v(3, 0x13) == .consistent)
        #expect(v(3, 0x77) == .diverged)
        #expect(v(2, 0x12) == .consistent)
        #expect(v(2, 0x77) == .diverged)
        #expect(v(1, 0x11) == .consistent)
        #expect(v(4, 0x77) == .ahead)
        #expect(v(3, 0x99) == .stale)
        #expect(v(2, 0x99) == .stale)
    }

    @Test("an epoch outside the window cannot be verified")
    func unverifiableAfterSnapshot() {
        var g = group()
        g.recentOpDigests = [:]
        g.recordDigest(rep(0x13), atEpoch: 3)
        #expect(g.headVerdict(GroupChatHead(epoch: 2, lastOpDigest: rep(0x12))) == .unverifiable)
        #expect(g.headVerdict(GroupChatHead(epoch: 2, lastOpDigest: rep(0x99))) == .unverifiable)
        #expect(g.headVerdict(GroupChatHead(epoch: 3, lastOpDigest: rep(0x13))) == .consistent)
    }

    // MARK: automaton

    @Test("the second divergent head warns once, the third does not")
    func warnsOnceOnTheSecond() {
        var g = group()
        let h = GroupChatHead(epoch: 3, lastOpDigest: rep(0x77))
        #expect(!note(&g, h, from: bob))
        #expect(note(&g, h, from: bob))
        #expect(!note(&g, h, from: bob))
    }

    @Test("a change of our own state starts the count again, a consistent head clears it")
    func ownStateAndConsistentReset() {
        var g = group()
        let h = GroupChatHead(epoch: 3, lastOpDigest: rep(0x77))
        #expect(!note(&g, h, from: bob))
        g.currentEpoch = 4
        g.lastOpDigest = rep(0x14)
        g.recordDigest(rep(0x14), atEpoch: 4)
        #expect(!note(&g, h, from: bob))
        #expect(g.headRecords[bob]?.count == 1)
        #expect(!note(&g, GroupChatHead(epoch: 4, lastOpDigest: rep(0x14)), from: bob))
        #expect(g.headRecords[bob] == nil)
        #expect(!note(&g, h, from: bob))
        #expect(note(&g, h, from: bob))
    }

    @Test("members are counted apart, stale and ahead heads never warn")
    func perMemberAndNoWarnVerdicts() {
        var g = group()
        let h = GroupChatHead(epoch: 3, lastOpDigest: rep(0x77))
        #expect(!note(&g, h, from: bob))
        #expect(!note(&g, h, from: carol))
        #expect(note(&g, h, from: carol))
        for _ in 0..<4 {
            #expect(!note(&g, GroupChatHead(epoch: 3, lastOpDigest: rep(0x99)), from: bob))
            #expect(!note(&g, GroupChatHead(epoch: 9, lastOpDigest: rep(0x77)), from: bob))
        }
        #expect(g.headRecords[bob] == nil)
        #expect(g.headRecords.count == 1)
    }

    @Test("the record is memory only: it does not reach the encoded group")
    func recordIsNotStored() throws {
        var g = group()
        let h = GroupChatHead(epoch: 3, lastOpDigest: rep(0x77))
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        let before = try encoder.encode(g)
        _ = note(&g, h, from: bob)
        #expect(try encoder.encode(g) == before)
    }

    // MARK: receive step on a store

    private func freshStore() throws -> ChatStore {
        SQLiteStorage._resetForTesting()
        let path = NSTemporaryDirectory() + "pizzini-grp-head-\(UUID()).sqlite"
        _ = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: Data(repeating: 0xC4, count: 32))
        return ChatStore()
    }

    @Test("the receive step drops a plaintext without a head and warns on the second divergent head")
    func receiveStep() throws {
        let store = try freshStore()
        store.state.groups.append(group())
        let gIdx = 0
        let text = Data("hello".utf8)

        // No head: dropped, no row.
        #expect(store.acceptGroupHead(text, groupAt: gIdx, sender: bob, label: "groupChat") == nil)

        let divergent = try #require(GroupChatHead.wrap(epoch: 3, lastOpDigest: rep(0x77), plaintext: text))
        let warnings = { store.state.groups[gIdx].log.filter { $0.kind == .system }.count }
        #expect(store.acceptGroupHead(divergent, groupAt: gIdx, sender: bob, label: "groupChat") == text)
        #expect(warnings() == 0)
        #expect(store.acceptGroupHead(divergent, groupAt: gIdx, sender: bob, label: "groupChat") == text)
        #expect(warnings() == 1)
        #expect(store.state.groups[gIdx].log.last?.text.contains("Bob") == true)
        #expect(store.acceptGroupHead(divergent, groupAt: gIdx, sender: bob, label: "groupChat") == text)
        #expect(warnings() == 1)

        // A consistent head shows the message and adds nothing.
        let fine = try #require(GroupChatHead.wrap(epoch: 3, lastOpDigest: rep(0x13), plaintext: text))
        #expect(store.acceptGroupHead(fine, groupAt: gIdx, sender: carol, label: "groupAction") == text)
        #expect(warnings() == 1)
    }

    // MARK: wiring

    @Test("the send path puts the head in front before it encrypts and keeps the transcript without it")
    func sendPathWiring() throws {
        let source = try String(contentsOf: URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("pizzini/ChatStoreGroups.swift"), encoding: .utf8)
        let send = try #require(source.range(of: "private func fanOutGroupPayload("))
        let body = String(source[send.lowerBound...])
        let wrap = try #require(body.range(of: "GroupChatHead.wrap("))
        let encrypt = try #require(body.range(of: "session.groupEncrypt(distributionId: myDist, plaintext: headed)"))
        #expect(wrap.lowerBound < encrypt.lowerBound)
        #expect(body.contains("transcriptInner(groupKind: kind, groupPlaintext: plaintext)"))
        // Both receivers go through the one step that takes the head off.
        #expect(source.contains("acceptGroupHead(plaintext, groupAt: gIdx, sender: sender, label: label)"))
    }
}
