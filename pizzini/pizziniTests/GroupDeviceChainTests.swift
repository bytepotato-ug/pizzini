import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// Groups with a member that has more than one device (docs/PROTOCOL.md 13.9):
/// every device has a sender-key chain of its own, a member's chain of device 1
/// is never replaced by the chain of its device 2, and a device other than 1
/// rotates without a signed operation.
@Suite("Group sender-key chains per device")
struct GroupDeviceChainTests {
    private let gid = Data(repeating: 0x47, count: 16)

    /// B's view of a group with A (admin), B and C.
    private func groupAtB() throws -> (group: ChatGroup, alice: Session, bob: Session, aId: Data, bId: Data, cId: Data) {
        let alice = try Session(), bob = try Session(), carol = try Session()
        let aId = try alice.identityPublic(), bId = try bob.identityPublic(), cId = try carol.identityPublic()
        let op = try realSignedCreate(by: alice, groupId: gid, name: "team", members: [(aId, .admin, "A"), (bId, .member, "B"), (cId, .member, "C")])
        let g = try #require(ChatGroup.create(fromCreate: op, signedBytes: try op.encoded(), localIdentityPub: bId))
        return (g, alice, bob, aId, bId, cId)
    }

    @Test("a member's two chains are both accepted; neither replaces the other")
    func twoChains() throws {
        var (g, _, _, aId, _, cId) = try groupAtB()
        let d1 = UUID(), d2 = UUID(), other = UUID()
        g.setDeviceDistId(d1, for: aId, device: 1)
        g.setDeviceDistId(d2, for: aId, device: 2)
        #expect(g.acceptsDistId(d1, from: aId) && g.acceptsDistId(d2, from: aId))
        #expect(g.currentDistId(of: aId, device: 1) == d1 && g.currentDistId(of: aId, device: 2) == d2 && g.currentDistId(of: aId, device: 3) == nil)
        // Not for another member, not for an id nobody announced.
        #expect(!g.acceptsDistId(d2, from: cId) && !g.acceptsDistId(other, from: aId))
        // Device 2 rotates: the new chain is current, the old one still decrypts what is in flight.
        let d2b = UUID()
        g.setDeviceDistId(d2b, for: aId, device: 2)
        #expect(g.currentDistId(of: aId, device: 2) == d2b && g.currentDistId(of: aId, device: 1) == d1)
        #expect(g.acceptsDistId(d2, from: aId) && g.acceptsDistId(d2b, from: aId) && g.acceptsDistId(d1, from: aId))
    }

    @Test("removing a member, or one of its devices, forgets the chains")
    func forgetting() throws {
        var (g, _, _, aId, _, cId) = try groupAtB()
        let d1 = UUID(), d2 = UUID(), d3 = UUID(), c1 = UUID()
        g.setDeviceDistId(d1, for: aId, device: 1)
        g.setDeviceDistId(d2, for: aId, device: 2)
        g.setDeviceDistId(d3, for: aId, device: 3)
        g.setDeviceDistId(c1, for: cId, device: 1)
        g.skdmDeviceRecipients.insert(.init(peer: aId, device: 2))
        g.forgetDeviceChain(of: aId, device: 2)
        #expect(!g.acceptsDistId(d2, from: aId))
        #expect(g.currentDistId(of: aId, device: 2) == nil && g.currentDistId(of: aId, device: 3) == d3)
        #expect(!g.skdmDeviceRecipients.contains(.init(peer: aId, device: 2)))
        g.forgetChains(of: aId)
        #expect(g.currentDistId(of: aId, device: 1) == nil && g.currentDistId(of: aId, device: 3) == nil)
        #expect(!g.acceptsDistId(d1, from: aId) && !g.acceptsDistId(d3, from: aId))
        #expect(g.currentDistId(of: cId, device: 1) == c1, "another member keeps its chain")
    }

    @Test("a RemoveMember operation drops every chain of the member")
    func removeMemberDropsDeviceChains() throws {
        var (g, alice, _, aId, bId, cId) = try groupAtB()
        let c2 = UUID()
        g.setDeviceDistId(UUID(), for: cId, device: 1)
        g.setDeviceDistId(c2, for: cId, device: 2)
        let op = try realSignedOp(by: alice, groupId: gid, epoch: g.currentEpoch + 1, parent: g.lastOpDigest, kind: .removeMember(peerId: cId), priorMemberSetRoot: g.memberSetRoot)
        var sx = ChatGroup.ApplySideEffects(localIdentityPub: bId, localDevice: 1)
        guard case .applied = g.apply(op, sideEffects: &sx) else { Issue.record("not applied"); return }
        #expect(g.deviceDistributionIds[cId] == nil && g.memberDistributionIds[cId] == nil && !g.acceptsDistId(c2, from: cId))
        _ = aId
    }

    @Test("a rotation operation of OUR account made on device 1 never replaces the chain of a linked device")
    func rotationOnLinkedDevice() throws {
        // A's group copy on A2: A is the operator of its own rotation made on A1.
        let alice = try Session(), bob = try Session()
        let aId = try alice.identityPublic(), bId = try bob.identityPublic()
        let op = try realSignedCreate(by: alice, groupId: gid, name: "team", members: [(aId, .admin, "A"), (bId, .member, "B")])
        var g = try #require(ChatGroup.create(fromCreate: op, signedBytes: try op.encoded(), localIdentityPub: aId))
        let own = UUID()
        g.myCurrentDistributionId = own
        g.memberDistributionIds[aId] = own
        let rotated = UUID()
        let rot = try realSignedOp(by: alice, groupId: gid, epoch: g.currentEpoch + 1, parent: g.lastOpDigest, kind: .rotateSenderKey(newDistributionId: rotated), priorMemberSetRoot: g.memberSetRoot)
        var sx = ChatGroup.ApplySideEffects(localIdentityPub: aId, localDevice: 2)
        guard case .applied = g.apply(rot, sideEffects: &sx) else { Issue.record("not applied"); return }
        #expect(g.memberDistributionIds[aId] == own && g.myCurrentDistributionId == own, "our own chain stays")
        #expect(g.deviceDistributionIds[aId] == nil, "device 1's chain is not read here: its messages arrive as transcripts")
        // On device 1 itself the same operation is the legacy one.
        var g1 = try #require(ChatGroup.create(fromCreate: op, signedBytes: try op.encoded(), localIdentityPub: aId))
        var sx1 = ChatGroup.ApplySideEffects(localIdentityPub: aId, localDevice: 1)
        guard case .applied = g1.apply(rot, sideEffects: &sx1) else { Issue.record("not applied"); return }
        #expect(g1.memberDistributionIds[aId] == rotated)
        // For another member (B's device) it is the operator's device 1 chain, as before.
        var gb = try #require(ChatGroup.create(fromCreate: op, signedBytes: try op.encoded(), localIdentityPub: bId))
        var sxb = ChatGroup.ApplySideEffects(localIdentityPub: bId, localDevice: 2)
        guard case .applied = gb.apply(rot, sideEffects: &sxb) else { Issue.record("not applied"); return }
        #expect(gb.memberDistributionIds[aId] == rotated && gb.deviceDistributionIds[aId] == nil)
    }

    @Test("a distribution id of a device other than 1 counts as bound in its group, so it cannot be spliced into another")
    func collisionAcrossGroups() throws {
        var (g, _, _, aId, _, _) = try groupAtB()
        let dist = UUID()
        g.setDeviceDistId(dist, for: aId, device: 2)
        let other = Data(repeating: 0x48, count: 16)
        #expect(ChatStore.distributionIdCollidesAcrossGroups([g], targetGroupId: other, sender: aId, dist: dist))
        #expect(!ChatStore.distributionIdCollidesAcrossGroups([g], targetGroupId: gid, sender: aId, dist: dist))
    }

    @Test("the chains of a member's devices are stored with the group and removed with it")
    @MainActor
    func persistence() throws {
        SQLiteStorage._resetForTesting()
        let path = NSTemporaryDirectory() + "pizzini-gchains-\(UUID()).sqlite"
        let store = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: Data(repeating: 0xC5, count: 32))
        var (g, _, _, aId, _, cId) = try groupAtB()
        let d2 = UUID(), d3 = UUID(), c2 = UUID()
        g.setDeviceDistId(d2, for: aId, device: 2)
        g.setDeviceDistId(d3, for: aId, device: 3)
        g.setDeviceDistId(c2, for: cId, device: 2)
        try store.upsertGroup(g)
        var loaded = try #require(try store.loadGroups().first { $0.id == gid })
        #expect(loaded.deviceDistributionIds == [aId: [2: d2, 3: d3], cId: [2: c2]])
        // A rotation of device 2 and the removal of device 3 are written, not appended.
        let d2b = UUID()
        loaded.setDeviceDistId(d2b, for: aId, device: 2)
        loaded.forgetDeviceChain(of: aId, device: 3)
        try store.upsertGroup(loaded)
        let again = try #require(try store.loadGroups().first { $0.id == gid })
        #expect(again.deviceDistributionIds == [aId: [2: d2b], cId: [2: c2]])
        try store.deleteGroup(id: gid)
        #expect(try store.loadGroups().isEmpty)
        // Stored again without chains: nothing is left over from before the delete.
        var fresh = g
        fresh.deviceDistributionIds = [:]
        try store.upsertGroup(fresh)
        #expect(try #require(try store.loadGroups().first).deviceDistributionIds.isEmpty, "the rows went with the group")
    }

    // MARK: Real sender keys

    @Test("B1 holds two chains of A: A1's messages still decrypt after A2's chain arrived, and A2's decrypt under device 2")
    func realChains() throws {
        let w = try MultiDeviceConversationTests.World()
        try w.installLists()
        let create = try realSignedCreate(by: w.a1, groupId: gid, name: "team", members: [(w.aId, .admin, "A"), (w.bId, .member, "B")])
        var b = try #require(ChatGroup.create(fromCreate: create, signedBytes: try create.encoded(), localIdentityPub: w.bId))
        // Chains of A1 and A2 reach B1 as SKDMs, in either order.
        let dist1 = UUID(), dist2 = UUID()
        let skdm1 = try w.a1.senderKeyDistributionCreate(distributionId: dist1)
        let skdm2 = try w.a2.senderKeyDistributionCreate(distributionId: dist2)
        let got2 = try w.b1.senderKeyDistributionProcess(senderIdentity: w.aId, senderDevice: 2, skdm: skdm2)
        b.setDeviceDistId(got2, for: w.aId, device: 2)
        let got1 = try w.b1.senderKeyDistributionProcess(senderIdentity: w.aId, senderDevice: 1, skdm: skdm1)
        b.setDeviceDistId(got1, for: w.aId, device: 1)
        // A1 writes after A2's chain was installed.
        let m1 = try w.a1.groupEncrypt(distributionId: dist1, plaintext: Data("from A1".utf8))
        let m2 = try w.a2.groupEncrypt(distributionId: dist2, plaintext: Data("from A2".utf8))
        let d1 = try #require(GroupEnvelope.distributionId(fromSenderKeyMessage: m1))
        let d2 = try #require(GroupEnvelope.distributionId(fromSenderKeyMessage: m2))
        #expect(b.acceptsDistId(d1, from: w.aId) && b.acceptsDistId(d2, from: w.aId))
        #expect(try w.b1.groupDecrypt(senderIdentity: w.aId, senderDevice: 1, ciphertext: m1) == Data("from A1".utf8))
        #expect(try w.b1.groupDecrypt(senderIdentity: w.aId, senderDevice: 2, ciphertext: m2) == Data("from A2".utf8))
        // The reference id of a message is the same no matter which device's copy computes it: it hashes the ciphertext.
        #expect(MessageActionCodec.groupReferenceId(groupId: gid, senderIdentity: w.aId, senderKeyMessage: m1) != MessageActionCodec.groupReferenceId(groupId: gid, senderIdentity: w.aId, senderKeyMessage: m2))
        // B1's own chain reaches both devices of A, which both read B1's messages.
        let distB = UUID()
        let skdmB = try w.b1.senderKeyDistributionCreate(distributionId: distB)
        #expect(try w.a1.senderKeyDistributionProcess(senderIdentity: w.bId, senderDevice: 1, skdm: skdmB) == distB)
        #expect(try w.a2.senderKeyDistributionProcess(senderIdentity: w.bId, senderDevice: 1, skdm: skdmB) == distB)
        let fromB = try w.b1.groupEncrypt(distributionId: distB, plaintext: Data("from B".utf8))
        #expect(try w.a1.groupDecrypt(senderIdentity: w.bId, senderDevice: 1, ciphertext: fromB) == Data("from B".utf8))
        #expect(try w.a2.groupDecrypt(senderIdentity: w.bId, senderDevice: 1, ciphertext: fromB) == Data("from B".utf8))
        // Device 2 leaves the account: its chain is forgotten and its messages no longer pass the group gate.
        b.forgetDeviceChain(of: w.aId, device: 2)
        #expect(!b.acceptsDistId(d2, from: w.aId) && b.acceptsDistId(d1, from: w.aId))
    }
}
