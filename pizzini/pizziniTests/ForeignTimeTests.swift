import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// A group header carries a timestamp the operator chooses freely. It must be held to the local clock before it becomes a
/// `Date`, so a hostile value can neither crash the receiver on the way into the database nor land in the future.
@MainActor
@Suite("Foreign timestamps are clamped to the local clock", .serialized)
struct ForeignTimeTests {
    private static let hostile: [UInt64] = [UInt64.max, 1 << 63, (1 << 63) - 1, (1 << 53) + 1, 4_000_000_000_000_000]
    private static let now = Date(timeIntervalSince1970: 1_700_000_000.5)

    @Test("shared vectors of the client core")
    func sharedVectors() throws {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("client-core/tests/vectors/clamp_foreign_time.json")
        let root = try #require(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        let cases = try #require(root["cases"] as? [[String: Any]])
        #expect(cases.count == 18)
        for c in cases {
            let name = try #require(c["name"] as? String)
            let unit = try #require(c["unit"] as? String)
            let text = try #require(c["input"] as? String)
            let input = try #require(UInt64(text))
            let nowSeconds = try #require(c["now"] as? Double)
            let now = Date(timeIntervalSince1970: nowSeconds)
            let expected = try #require(c["expected"] as? Double)
            let got = unit == "millis"
                ? ForeignTime.date(milliseconds: input, now: now)
                : ForeignTime.date(seconds: input, now: now)
            // Date keeps seconds since 2001, so the 1970-based read-back differs by float rounding only.
            #expect(abs(got.timeIntervalSince1970 - expected) < 1e-5, "\(name)")
        }
    }

    @Test("a NaN clock yields the epoch")
    func nanClock() {
        #expect(ForeignTime.date(milliseconds: 5000, now: Date(timeIntervalSince1970: .nan)).timeIntervalSince1970 == 0)
    }

    private func unsignedCreate(me: Data, other: Data, millis: UInt64) -> GroupOp {
        GroupOp(
            groupId: Data(repeating: 0xC1, count: GroupOp.groupIdSize), epoch: 0, parentDigest: GroupOp.zeroParentDigest,
            operatorIdentity: other, timestampMillis: millis, priorMemberSetRoot: ChatGroup.memberSetRoot(of: []),
            kind: .create(name: "g", initialMembers: [
                GroupOpInitialMember(peerId: other, role: .admin, displayName: "A"),
                GroupOpInitialMember(peerId: me, role: .member, displayName: "B"),
            ]),
            signature: Data(repeating: 0, count: GroupOp.signatureSize),
        )
    }

    private func store() throws -> SQLiteStorage {
        SQLiteStorage._resetForTesting()
        let path = FileManager.default.temporaryDirectory.appendingPathComponent("pz-ft-\(UUID().uuidString).sqlite").path
        return try SQLiteStorage._bootstrapForTesting(path: path, rawKey: Data(repeating: 0x46, count: 32))
    }

    @Test("Create with a hostile timestamp is clamped and survives the database")
    func createClamped() throws {
        let me = try Session().identityPublic()
        let other = try Session().identityPublic()
        let db = try store()
        for ms in Self.hostile {
            let op = unsignedCreate(me: me, other: other, millis: ms)
            let g = try #require(ChatGroup.create(fromCreate: op, signedBytes: op.encoded(), localIdentityPub: me, now: Self.now))
            #expect(g.createdAt == Self.now)
            #expect(g.lastRotatedAt == Self.now)
            try db.upsertGroup(g)
        }
        let loaded = try db.loadGroups()
        #expect(loaded.count == 1)
        #expect(loaded[0].createdAt.timeIntervalSince1970 <= Date().timeIntervalSince1970)
        // Real clock: nothing the peer sends lies ahead of the receiver.
        let op = unsignedCreate(me: me, other: other, millis: UInt64.max)
        let g = try #require(ChatGroup.create(fromCreate: op, signedBytes: op.encoded(), localIdentityPub: me))
        #expect(g.createdAt <= Date())
    }

    @Test("Create keeps an honest timestamp in the past")
    func createKeepsPast() throws {
        let me = try Session().identityPublic()
        let other = try Session().identityPublic()
        let op = unsignedCreate(me: me, other: other, millis: 1_500_000_000_250)
        let g = try #require(ChatGroup.create(fromCreate: op, signedBytes: op.encoded(), localIdentityPub: me, now: Self.now))
        #expect(g.createdAt.timeIntervalSince1970 == 1_500_000_000.25)
    }

    @Test("Bootstrap with a hostile timestamp is clamped and survives the database")
    func bootstrapClamped() throws {
        let me = try Session().identityPublic()
        let other = try Session().identityPublic()
        let db = try store()
        let members = [
            GroupMember(peerId: other, displayName: "A", role: .admin, joinedAtEpoch: 0, status: .active, addedBy: other),
            GroupMember(peerId: me, displayName: "B", role: .member, joinedAtEpoch: 0, status: .active, addedBy: other),
        ]
        for ms in Self.hostile {
            let b = GroupBootstrap(
                groupId: Data(repeating: 0xC2, count: 16), displayName: "g", members: members, currentEpoch: 1,
                lastOpDigest: Data(repeating: 0xBB, count: 32), operatorIdentity: other, timestampMillis: ms,
                memberSetRoot: ChatGroup.memberSetRoot(of: members),
                signature: Data(repeating: 0, count: GroupOp.signatureSize),
            )
            let g = try #require(b.intoChatGroup(localIdentityPub: me, now: Self.now))
            #expect(g.createdAt == Self.now)
            #expect(g.lastRotatedAt == Self.now)
            try db.upsertGroup(g)
        }
        #expect(try db.loadGroups().count == 1)
    }
}
