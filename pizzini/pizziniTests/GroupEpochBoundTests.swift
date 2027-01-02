import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// The bound on a group's epoch and the limits of an admin resync (PROTOCOL 13.5): a snapshot may not jump further than the
/// digest window, may not name an epoch beyond the range, and may not change more than its operator could change with
/// operations (his own row and the admins senior to him). The golden vectors (`GroupGoldenVectorTests`) pin the same
/// verdicts for the Rust core.
@Suite("Groups: epoch bound and resync limits")
struct GroupEpochBoundTests {
    private struct Party {
        let session: Session
        let id: Data
        init() throws {
            session = try Session()
            id = try session.identityPublic()
        }
    }

    private static let gid = Data(repeating: 9, count: 16)

    /// Admin a created the group; then b (admin), c (member, older than d), d (admin) and x (member) joined in that order,
    /// so a is senior to b, b to c, c to d, d to x.
    private struct Fixture {
        let a: Party, b: Party, c: Party, d: Party, x: Party
        var g: ChatGroup

        init() throws {
            (a, b, c, d, x) = try (Party(), Party(), Party(), Party(), Party())
            let create = try realSignedCreate(by: self.a.session, groupId: gid, name: "team", members: [(self.a.id, .admin, "")])
            guard var g = ChatGroup.create(fromCreate: create, signedBytes: try create.encoded(), localIdentityPub: self.a.id) else { throw Failure.setup }
            g.pendingInvitation = false
            let (a, b, c, d, x) = (self.a, self.b, self.c, self.d, self.x)
            func go(_ kind: GroupOpKind) throws {
                let op = try realSignedOp(
                    by: a.session, groupId: g.id, epoch: g.currentEpoch + 1, parent: g.lastOpDigest,
                    kind: kind, priorMemberSetRoot: g.memberSetRoot,
                )
                guard case .applied = g.apply(op) else { throw Failure.setup }
            }
            try go(.addMember(peerId: b.id, role: .admin, displayName: "B"))
            try go(.addMember(peerId: c.id, role: .member, displayName: "C"))
            try go(.addMember(peerId: d.id, role: .admin, displayName: "D"))
            try go(.addMember(peerId: x.id, role: .member, displayName: "X"))
            self.g = g
        }
    }

    private enum Failure: Error { case setup }

    private static func signed(_ signer: Party, _ g: ChatGroup, members: [GroupMember]? = nil, epoch: UInt64) throws -> GroupBootstrap {
        let ms = members ?? g.members
        let unsigned = GroupBootstrap(
            groupId: g.id, displayName: g.displayName, members: ms, currentEpoch: epoch, lastOpDigest: g.lastOpDigest,
            operatorIdentity: signer.id, timestampMillis: 9_999, memberSetRoot: ChatGroup.memberSetRoot(of: ms),
            signature: Data(repeating: 0, count: 64),
        )
        let sig = try signer.session.identitySign(try unsigned.encodedHeader(), contextTag: Session.SignatureContext.groupBootstrap)
        return GroupBootstrap(
            groupId: unsigned.groupId, displayName: unsigned.displayName, members: unsigned.members, currentEpoch: unsigned.currentEpoch,
            lastOpDigest: unsigned.lastOpDigest, operatorIdentity: unsigned.operatorIdentity, timestampMillis: unsigned.timestampMillis,
            memberSetRoot: unsigned.memberSetRoot, signature: sig,
        )
    }

    /// The verdict of group `g` on a snapshot of `signer`; `g` takes the snapshot when it is accepted.
    private static func resync(
        _ g: inout ChatGroup, by signer: Party, local: Party, members: [GroupMember]? = nil, epoch: UInt64,
    ) throws -> ResyncDrop? {
        let snap = try signed(signer, g, members: members, epoch: epoch)
        let body = GroupEnvelope.encodeBootstrap(groupId: g.id, bootstrapBytes: try snap.encoded())
        let r = g.evaluateIncomingResync(payload: body, sender: signer.id, local: local.id, operatorIsContact: { $0 == signer.id })
        if case let .failure(why) = r { return why }
        return nil
    }

    private static func edit(_ rows: [GroupMember], _ peer: Data, _ change: (inout GroupMember) -> Void) -> [GroupMember] {
        var out = rows
        change(&out[out.firstIndex { $0.peerId == peer }!])
        return out
    }

    // MARK: R1 to R4: the jump

    @Test("R1: a jump of exactly the window is taken")
    func r1JumpAtTheLimit() throws {
        var f = try Fixture()
        let at = f.g.currentEpoch
        #expect(try Self.resync(&f.g, by: f.a, local: f.c, epoch: at + ChatGroup.resyncMaxEpochJump) == nil)
        #expect(f.g.currentEpoch == at + ChatGroup.resyncMaxEpochJump)
    }

    @Test("R2: one epoch more than the window is refused and the group stays")
    func r2JumpBeyondTheLimit() throws {
        var f = try Fixture()
        let before = f.g
        let at = f.g.currentEpoch
        #expect(try Self.resync(&f.g, by: f.a, local: f.c, epoch: at + ChatGroup.resyncMaxEpochJump + 1) == .epochJumpTooLarge)
        #expect(f.g.currentEpoch == before.currentEpoch && f.g.members == before.members && f.g.lastOpDigest == before.lastOpDigest)
    }

    @Test("R3: the last epoch of the range is still a jump too large from a young group")
    func r3EndOfRangeIsAJump() throws {
        var f = try Fixture()
        #expect(try Self.resync(&f.g, by: f.a, local: f.c, epoch: ChatGroup.groupEpochMax) == .epochJumpTooLarge)
    }

    @Test("R4: an epoch beyond the range is structural, including the top of the number range")
    func r4BeyondTheRange() throws {
        var f = try Fixture()
        for e in [ChatGroup.groupEpochMax + 1, UInt64.max - 1, UInt64.max] {
            #expect(try Self.resync(&f.g, by: f.a, local: f.c, epoch: e) == .structural, "epoch \(e)")
        }
    }

    // MARK: R5 to R10: the seniors

    @Test("R5: a junior admin cannot remove a senior one by snapshot")
    func r5RemoveSenior() throws {
        var f = try Fixture()
        let rows = Self.edit(f.g.members, f.a.id) { $0.status = .removed }
        #expect(try Self.resync(&f.g, by: f.d, local: f.c, members: rows, epoch: f.g.currentEpoch + 1) == .touchesSeniors)
    }

    @Test("R6: a senior admin removes a junior one by snapshot")
    func r6RemoveJunior() throws {
        var f = try Fixture()
        let rows = Self.edit(f.g.members, f.d.id) { $0.status = .removed }
        #expect(try Self.resync(&f.g, by: f.a, local: f.c, members: rows, epoch: f.g.currentEpoch + 1) == nil)
        #expect(f.g.members.first { $0.peerId == f.d.id }?.status == .removed)
    }

    @Test("R7: a snapshot cannot make an admin out of someone senior to its operator")
    func r7PromoteSenior() throws {
        var f = try Fixture()
        let rows = Self.edit(f.g.members, f.c.id) { $0.role = .admin }
        #expect(try Self.resync(&f.g, by: f.d, local: f.c, members: rows, epoch: f.g.currentEpoch + 1) == .touchesSeniors)
    }

    @Test("R8: an operator cannot rewrite his own join epoch")
    func r8OwnRow() throws {
        var f = try Fixture()
        let rows = Self.edit(f.g.members, f.d.id) { $0.joinedAtEpoch = 0 }
        #expect(try Self.resync(&f.g, by: f.d, local: f.c, members: rows, epoch: f.g.currentEpoch + 1) == .touchesSeniors)
        let byOther = Self.edit(f.g.members, f.d.id) { $0.addedBy = f.b.id }
        #expect(try Self.resync(&f.g, by: f.d, local: f.c, members: byOther, epoch: f.g.currentEpoch + 1) == .touchesSeniors)
    }

    @Test("R9: an admin rebuilds those junior to him: removes one admin, promotes a member")
    func r9RebuildJuniors() throws {
        var f = try Fixture()
        var rows = Self.edit(f.g.members, f.d.id) { $0.status = .removed }
        rows = Self.edit(rows, f.x.id) { $0.role = .admin }
        #expect(try Self.resync(&f.g, by: f.b, local: f.c, members: rows, epoch: f.g.currentEpoch + 1) == nil)
        #expect(f.g.members.first { $0.peerId == f.x.id }?.role == .admin)
    }

    @Test("R10: an admin cannot demote a senior one by snapshot")
    func r10DemoteSenior() throws {
        var f = try Fixture()
        let rows = Self.edit(f.g.members, f.a.id) { $0.role = .member }
        #expect(try Self.resync(&f.g, by: f.b, local: f.c, members: rows, epoch: f.g.currentEpoch + 1) == .touchesSeniors)
    }

    // MARK: R11 and R12: the range

    @Test("R11: a newcomer bootstrap at the last epoch makes a group, one beyond does not")
    func r11Bootstrap() throws {
        let f = try Fixture()
        let atEnd = try Self.signed(f.a, f.g, epoch: ChatGroup.groupEpochMax)
        #expect(atEnd.intoChatGroup(localIdentityPub: f.c.id) != nil)
        let beyond = try Self.signed(f.a, f.g, epoch: ChatGroup.groupEpochMax + 1)
        #expect(beyond.intoChatGroup(localIdentityPub: f.c.id) == nil)
        let top = try Self.signed(f.a, f.g, epoch: .max - 1)
        #expect(top.intoChatGroup(localIdentityPub: f.c.id) == nil)
    }

    @Test("R12: a group at the last epoch takes no op, an op beyond the range is refused and never parked")
    func r12Apply() throws {
        var f = try Fixture()
        let beyondOp = try realSignedOp(
            by: f.a.session, groupId: f.g.id, epoch: ChatGroup.groupEpochMax + 1, parent: f.g.lastOpDigest,
            kind: .rename(newName: "x"), priorMemberSetRoot: f.g.memberSetRoot,
        )
        #expect(f.g.apply(beyondOp) == .rejectedMalformed("epoch out of range"))
        #expect(f.g.pendingOps.isEmpty)

        f.g.currentEpoch = ChatGroup.groupEpochMax
        let atEnd = try realSignedOp(
            by: f.a.session, groupId: f.g.id, epoch: ChatGroup.groupEpochMax, parent: f.g.lastOpDigest,
            kind: .rename(newName: "x"), priorMemberSetRoot: f.g.memberSetRoot,
        )
        #expect(f.g.apply(atEnd) == .rejectedMalformed("group epoch exhausted"))
        let old = try realSignedOp(
            by: f.a.session, groupId: f.g.id, epoch: 2, parent: f.g.lastOpDigest,
            kind: .rename(newName: "y"), priorMemberSetRoot: f.g.memberSetRoot,
        )
        #expect(f.g.apply(old) == .rejectedMalformed("group epoch exhausted"))

        // The last epoch itself is still reachable: from one below, one op applies.
        f.g.currentEpoch = ChatGroup.groupEpochMax - 1
        let last = try realSignedOp(
            by: f.a.session, groupId: f.g.id, epoch: ChatGroup.groupEpochMax, parent: f.g.lastOpDigest,
            kind: .rename(newName: "z"), priorMemberSetRoot: f.g.memberSetRoot,
        )
        #expect(f.g.apply(last) == .applied(epoch: ChatGroup.groupEpochMax))
    }
}
