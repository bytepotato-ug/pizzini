import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// The mandatory sender-key rotation after a RemoveMember (docs/PROTOCOL.md 13.6) carries no signed
/// RotateSenderKey operation. If it did, every remaining member would sign a different operation for
/// the same epoch; with the fork rule (13.3) the chains still converge, but all rotations except one would
/// be taken back, and a rotation is never signed again.
///
/// Two layers, because a `ChatStore` cannot be wired to a second one in process (one global
/// `SQLiteStorage`, outbound frames need a connected relay and delivery tokens, and nothing captures them):
///  1. a real `ChatStore` as the admin runs the real remove path and must not advance the epoch for its rotation;
///  2. four members with real libsignal sessions and the real `ChatGroup.apply` run the whole scenario.
///     The signed rotation is run next to it as a control: it converges, and loses all rotations but one.
@MainActor
@Suite("Group: rotation after RemoveMember forks nothing")
struct GroupRemoveRotationTests {
    private let gid = Data(repeating: 0x5A, count: 16)

    // MARK: Layer 1: the real host path

    private func freshStore() throws -> ChatStore {
        SQLiteStorage._resetForTesting()
        let path = NSTemporaryDirectory() + "pizzini-grp-rot-\(UUID()).sqlite"
        _ = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: Data(repeating: 0xC7, count: 32))
        return ChatStore()
    }

    @Test("ChatStore.removeFromGroup rotates the admin's own chain without an operation; the next rename takes the next epoch")
    func hostAdminRotationIsUnsigned() throws {
        let store = try freshStore()
        let session = try #require(store.session)
        let myCard = try #require(store.myCard)
        let b = try Session(), c = try Session(), d = try Session()
        let bId = try b.identityPublic(), cId = try c.identityPublic(), dId = try d.identityPublic()

        let create = try #require(store.signOp(
            session: session, groupId: gid, epoch: 0, parent: GroupOp.zeroParentDigest,
            operatorIdentity: myCard.peerId, priorMemberSetRoot: ChatGroup.memberSetRoot(of: []),
            kind: .create(name: "team", initialMembers: [
                GroupOpInitialMember(peerId: myCard.peerId, role: .admin, displayName: ""),
                GroupOpInitialMember(peerId: bId, role: .member, displayName: "B"),
                GroupOpInitialMember(peerId: cId, role: .member, displayName: "C"),
                GroupOpInitialMember(peerId: dId, role: .member, displayName: "D"),
            ]),
        ))
        var group = try #require(ChatGroup.create(fromCreate: create, signedBytes: try create.encoded(), localIdentityPub: myCard.peerId))
        group.pendingInvitation = false
        for i in group.members.indices { group.members[i].status = .active }
        let oldDist = UUID()
        _ = try session.senderKeyDistributionCreate(distributionId: oldDist)
        group.myCurrentDistributionId = oldDist
        group.memberDistributionIds[myCard.peerId] = oldDist
        store.state.groups.append(group)
        Storage.upsertGroup(group)

        #expect(store.removeFromGroup(groupId: gid, peerIdentity: dId))
        let afterRemove = try #require(store.state.groups.first { $0.id == gid })
        #expect(afterRemove.currentEpoch == 1, "the remove is the only operation: the rotation signed none")
        let newDist = try #require(afterRemove.myCurrentDistributionId)
        #expect(newDist != oldDist, "the chain was rotated")
        #expect(afterRemove.memberDistributionIds[myCard.peerId] == newDist)
        #expect(afterRemove.activeMembers.count == 3)

        #expect(store.renameGroup(groupId: gid, newName: "renamed"))
        let afterRename = try #require(store.state.groups.first { $0.id == gid })
        #expect(afterRename.currentEpoch == 2 && afterRename.displayName == "renamed")
    }

    // MARK: Layer 2: four members, real sessions, real state machine

    private final class Member {
        let name: String
        let session: Session
        let id: Data
        var group: ChatGroup
        var requestedRotation = false
        var equivocations: [UInt64] = []

        init(name: String, session: Session, group: ChatGroup, id: Data) {
            self.name = name; self.session = session; self.group = group; self.id = id
        }

        @discardableResult
        func apply(_ op: GroupOp) -> ChatGroup.ApplyOutcome {
            var sx = ChatGroup.ApplySideEffects(localIdentityPub: id, localDevice: 1)
            let outcome = group.apply(op, sideEffects: &sx)
            if sx.requestSelfRotation { requestedRotation = true }
            if let e = sx.equivocationEpoch { equivocations.append(e) }
            return outcome
        }

        /// Chain id of ours, installed locally and shipped as an SKDM to the others (as the host does).
        func mintChain() throws -> (dist: UUID, skdm: Data) {
            let dist = UUID()
            let skdm = try session.senderKeyDistributionCreate(distributionId: dist)
            group.myCurrentDistributionId = dist
            group.memberDistributionIds[id] = dist
            return (dist, skdm)
        }

        /// What `handleGroupKeyDistribution` does for an active sender: install and remember the id.
        func receive(skdm: Data, from sender: Member) throws {
            let dist = try session.senderKeyDistributionProcess(senderIdentity: sender.id, senderDevice: 1, skdm: skdm)
            group.setDeviceDistId(dist, for: sender.id, device: 1)
        }
    }

    private struct Scenario {
        let a: Member, b: Member, c: Member, d: Member
        var members: [Member] { [a, b, c, d] }
        var remaining: [Member] { [a, b, c] }
        let removeDigest: Data
    }

    private func start() throws -> Scenario {
        let sessions = try (0..<4).map { _ in try Session() }
        let ids = try sessions.map { try $0.identityPublic() }
        let create = try realSignedCreate(by: sessions[0], groupId: gid, name: "team", members: [
            (ids[0], .admin, "A"), (ids[1], .member, "B"), (ids[2], .member, "C"), (ids[3], .member, "D"),
        ])
        let names = ["A", "B", "C", "D"]
        let ms: [Member] = try (0..<4).map { i in
            var g = try #require(ChatGroup.create(fromCreate: create, signedBytes: try create.encoded(), localIdentityPub: ids[i]))
            g.pendingInvitation = false
            for k in g.members.indices { g.members[k].status = .active }
            return Member(name: names[i], session: sessions[i], group: g, id: ids[i])
        }
        // Everyone's first chain reaches everyone else.
        for m in ms {
            let (_, skdm) = try m.mintChain()
            for o in ms where o !== m { try o.receive(skdm: skdm, from: m) }
        }
        // A removes D; D is not sent the operation (the host broadcasts to active members only).
        let removeOp = try realSignedOp(by: sessions[0], groupId: gid, epoch: 1, parent: ms[0].group.lastOpDigest,
                                        kind: .removeMember(peerId: ids[3]), priorMemberSetRoot: ms[0].group.memberSetRoot)
        for m in ms.prefix(3) {
            guard case .applied = m.apply(removeOp) else { Issue.record("remove not applied at \(m.name)"); break }
        }
        return Scenario(a: ms[0], b: ms[1], c: ms[2], d: ms[3], removeDigest: ms[0].group.lastOpDigest)
    }

    /// The rotation as the host does it with `signed: false`: new chain, SKDM to the other remaining members.
    private func rotateUnsigned(_ s: Scenario) throws {
        for m in s.remaining {
            let (_, skdm) = try m.mintChain()
            for o in s.remaining where o !== m { try o.receive(skdm: skdm, from: m) }
        }
    }

    @Test("A removes D, A, B and C rotate, A renames: no fork, the rename applies everywhere, D is shut out of the new chains")
    func scenario() throws {
        let s = try start()
        #expect(s.remaining.allSatisfy { $0.requestedRotation }, "the state machine asks every remaining member to rotate")
        let oldB = try #require(s.b.group.myCurrentDistributionId)
        try rotateUnsigned(s)
        let newB = try #require(s.b.group.myCurrentDistributionId)
        #expect(newB != oldB)
        // A message of B's still on the OLD chain, sent after the rotation (in flight, or from a lagging client).
        let oldChainMessage = try s.b.session.groupEncrypt(distributionId: oldB, plaintext: Data("old chain".utf8))

        let rename = try realSignedOp(by: s.a.session, groupId: gid, epoch: 2, parent: s.a.group.lastOpDigest,
                                      kind: .rename(newName: "renamed"), priorMemberSetRoot: s.a.group.memberSetRoot)
        for m in s.remaining {
            guard case .applied(let e) = m.apply(rename), e == 2 else { Issue.record("rename not applied at \(m.name)"); continue }
        }

        // (a) one operation chain, no equivocation anywhere.
        #expect(s.remaining.allSatisfy { $0.equivocations.isEmpty })
        #expect(Set(s.remaining.map { $0.group.lastOpDigest }).count == 1)
        #expect(s.remaining.allSatisfy { $0.group.currentEpoch == 2 })
        #expect(s.remaining.allSatisfy { $0.group.lastOpDigest != s.removeDigest })
        // (b) the rename is in.
        #expect(s.remaining.allSatisfy { $0.group.displayName == "renamed" })

        // (c) a message of B on the new chain decrypts at A and C, and their gate takes its distribution id.
        let msg = try s.b.session.groupEncrypt(distributionId: newB, plaintext: Data("after rotation".utf8))
        #expect(GroupEnvelope.distributionId(fromSenderKeyMessage: msg) == newB)
        for r in [s.a, s.c] {
            #expect(r.group.currentDistId(of: s.b.id, device: 1) == newB)
            #expect(r.group.acceptsDistId(newB, from: s.b.id))
            #expect(try r.session.groupDecrypt(senderIdentity: s.b.id, senderDevice: 1, ciphertext: msg) == Data("after rotation".utf8))
        }

        // (d) D never got a new SKDM and cannot read it. Its own view is stale and refuses the id too.
        #expect(s.d.group.currentDistId(of: s.b.id, device: 1) == oldB)
        #expect(!s.d.group.acceptsDistId(newB, from: s.b.id))
        #expect(throws: (any Error).self) {
            _ = try s.d.session.groupDecrypt(senderIdentity: s.b.id, senderDevice: 1, ciphertext: msg)
        }
        #expect(s.a.group.members.first { $0.peerId == s.d.id }?.status == .removed)
        #expect(s.a.group.memberDistributionIds[s.d.id] == nil, "A forgot D's chains")

        // (e) the rule for the old chain: `acceptsDistId` keeps the superseded id (at most `distIdHistoryDepth`
        // per member) so in-flight messages still decrypt. A and C take it, libsignal still holds the chain.
        // The same bytes are readable by D too: the history window is what a rotation does not close.
        for r in [s.a, s.c] {
            #expect(r.group.acceptsDistId(oldB, from: s.b.id))
            #expect(try r.session.groupDecrypt(senderIdentity: s.b.id, senderDevice: 1, ciphertext: oldChainMessage) == Data("old chain".utf8))
        }
        #expect(try s.d.session.groupDecrypt(senderIdentity: s.b.id, senderDevice: 1, ciphertext: oldChainMessage) == Data("old chain".utf8))
        // After more than `distIdHistoryDepth` further rotations the old id is refused.
        var g = s.a.group
        for _ in 0...ChatGroup.distIdHistoryDepth { g.setMemberDistId(UUID(), for: s.b.id) }
        #expect(!g.acceptsDistId(oldB, from: s.b.id))
    }

    /// Control. Before the fork rule (PROTOCOL 13.3) three signed rotations at one epoch forked the chain for good:
    /// each receiver called the others' operations an equivocation and a later rename never applied on the other side.
    /// Now the contested epoch is decided by rank, so the chains converge, but only the winner's rotation survives and
    /// the rotations of the others are taken back; that is why the host still signs no rotation here.
    @Test("control: the same rotation WITH a signed RotateSenderKey op each converges by the fork rule, and the losing rotations are taken back")
    func signedRotationConverges() throws {
        let s = try start()
        // Each remaining member signs its own operation for epoch 2 (what the host did before the fix).
        var rotations: [(Member, GroupOp)] = []
        for m in s.remaining {
            let (dist, _) = try m.mintChain()
            let op = try realSignedOp(by: m.session, groupId: gid, epoch: 2, parent: m.group.lastOpDigest,
                                      kind: .rotateSenderKey(newDistributionId: dist), priorMemberSetRoot: m.group.memberSetRoot)
            guard case .applied = m.apply(op) else { Issue.record("own rotation not applied at \(m.name)"); continue }
            rotations.append((m, op))
        }
        for (from, op) in rotations {
            for to in s.remaining where to !== from {
                switch to.apply(op) {
                case .applied, .rejectedLostFork: break   // the op won, or it lost the contested epoch
                default: Issue.record("unexpected outcome at \(to.name) for \(from.name)'s op")
                }
            }
        }
        #expect(s.remaining.allSatisfy { $0.equivocations.isEmpty })
        #expect(Set(s.remaining.map { $0.group.lastOpDigest }).count == 1, "one chain of operations")
        // A renames on top of the common chain: B and C apply it too.
        let rename = try realSignedOp(by: s.a.session, groupId: gid, epoch: 3, parent: s.a.group.lastOpDigest,
                                      kind: .rename(newName: "renamed"), priorMemberSetRoot: s.a.group.memberSetRoot)
        for m in s.remaining {
            #expect({ if case .applied = m.apply(rename) { return true } else { return false } }())
            #expect(m.group.displayName == "renamed")
        }
    }
}
