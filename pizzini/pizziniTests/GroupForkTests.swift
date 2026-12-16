import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// The operation chain fork rule, the queue lanes and the admin resync (PROTOCOL 13.3 and 13.5), as pure state machine tests.
/// Mirrors `client-core/tests/group_fork.rs`: two admins that sign at the same epoch converge on one chain in any order of
/// arrival, the removal of an admin outranks whatever he signs at the same epoch, a flood of ops signed by throwaway keys does
/// not displace a genuine parked op, and a signed snapshot heals a group that forked where the rule cannot (no state to go
/// back to). The golden vectors (`GroupGoldenVectorTests`) pin the same behaviour for the Rust core.
@Suite("Groups: fork rule, queue lanes and resync")
struct GroupForkTests {
    private struct Party {
        let session: Session
        let id: Data
        init() throws {
            session = try Session()
            id = try session.identityPublic()
        }
    }

    private static let gid = Data(repeating: 7, count: 16)

    /// A group at epoch 1 with admins a and b and member c, as `a` sees it.
    private static func base(_ a: Party, _ b: Party, _ c: Party) throws -> ChatGroup {
        let create = try realSignedCreate(by: a.session, groupId: gid, name: "team", members: [(a.id, .admin, ""), (b.id, .member, "B"), (c.id, .member, "C")])
        var g = try #require(ChatGroup.create(fromCreate: create, signedBytes: create.encoded(), localIdentityPub: a.id))
        g.pendingInvitation = false
        let promote = try sign(a, g, .promoteAdmin(peerId: b.id))
        #expect(g.apply(promote) == .applied(epoch: 1))
        return g
    }

    /// An op of `who` on top of the state `g` holds (or at an explicit epoch and parent).
    private static func sign(_ who: Party, _ g: ChatGroup, _ kind: GroupOpKind, epoch: UInt64? = nil, parent: Data? = nil, root: Data? = nil) throws -> GroupOp {
        try realSignedOp(by: who.session, groupId: g.id, epoch: epoch ?? g.currentEpoch + 1, parent: parent ?? g.lastOpDigest, kind: kind, priorMemberSetRoot: root ?? g.memberSetRoot)
    }

    /// The rank of `op` as every member computes it: from the member list of the state the op was signed on.
    private static func rank(_ op: GroupOp, in g: ChatGroup) throws -> ForkRank {
        try #require(ChatGroup.forkRank(rows: g.members, op: op, digest: op.digest()))
    }

    /// Two renames at epoch 2 with the same parent, the better rank first. `a` created the group, so `a` is the senior
    /// admin and wins whatever the digests say.
    /// With `loserDigestHigher` the loser is signed again until its digest is above the winner's: the resync rule
    /// still compares digests, so a test that heals the fork needs that order to be certain.
    private static func contest(_ a: Party, _ b: Party, _ g: ChatGroup, loserDigestHigher: Bool = false) throws -> (win: GroupOp, lose: GroupOp) {
        let x = try sign(a, g, .rename(newName: "from a"))
        var y = try sign(b, g, .rename(newName: "from b"))
        if loserDigestHigher {
            for _ in 0..<400 where try !byteLexLess(x.digest(), y.digest()) { y = try sign(b, g, .rename(newName: "from b")) }
        }
        return try rank(y, in: g).isLess(than: rank(x, in: g)) ? (y, x) : (x, y)
    }

    private static func apply(_ g: inout ChatGroup, _ op: GroupOp) -> (ChatGroup.ApplyOutcome, ChatGroup.ApplySideEffects) {
        var sx = ChatGroup.ApplySideEffects()
        let out = g.apply(op, sideEffects: &sx)
        return (out, sx)
    }

    @Test("two admins at one epoch converge in both orders of arrival")
    func convergesInBothOrders() throws {
        for _ in 0..<4 {
            let (a, b, c) = try (Party(), Party(), Party())
            let g0 = try Self.base(a, b, c)
            let (win, lose) = try Self.contest(a, b, g0)
            // Winner first: the loser changes nothing and is no equivocation.
            var first = g0
            #expect(Self.apply(&first, win).0 == .applied(epoch: 2))
            let (out, sx) = Self.apply(&first, lose)
            #expect(out == .rejectedLostFork(epoch: 2))
            #expect(sx.equivocationEpoch == nil)
            // Loser first: the winner takes its place and the loser is reported as taken back.
            var second = g0
            #expect(Self.apply(&second, lose).0 == .applied(epoch: 2))
            let (out2, sx2) = Self.apply(&second, win)
            #expect(out2 == .applied(epoch: 2))
            #expect(sx2.reorgEpoch == 2)
            #expect(sx2.undoneOps == [try lose.encoded()])
            #expect(first.currentEpoch == second.currentEpoch && first.lastOpDigest == second.lastOpDigest)
            #expect(first.displayName == second.displayName && first.members == second.members)
            #expect(first.recentOpDigests == second.recentOpDigests)
            // The chain goes on from the winner on both.
            let next = try Self.sign(a, first, .rename(newName: "later"))
            #expect(Self.apply(&first, next).0 == .applied(epoch: 3))
            #expect(Self.apply(&second, next).0 == .applied(epoch: 3))
            #expect(first.lastOpDigest == second.lastOpDigest)
        }
    }

    @Test("the losing branch is taken back with everything built on it")
    func takesBackTheBranch() throws {
        let (a, b, c) = try (Party(), Party(), Party())
        let g0 = try Self.base(a, b, c)
        let (win, lose) = try Self.contest(a, b, g0)
        var g = g0
        #expect(Self.apply(&g, lose).0 == .applied(epoch: 2))
        let onTop = try Self.sign(a, g, .rename(newName: "on the loser"))
        #expect(Self.apply(&g, onTop).0 == .applied(epoch: 3))
        let more = try Self.sign(a, g, .promoteAdmin(peerId: c.id))
        #expect(Self.apply(&g, more).0 == .applied(epoch: 4))
        #expect(g.role(of: c.id) == .admin)
        #expect(g.undo.epochs == [1, 2, 3, 4])
        let (out, sx) = Self.apply(&g, win)
        #expect(out == .applied(epoch: 2))
        #expect(sx.undoneOps == [try lose.encoded(), try onTop.encoded(), try more.encoded()])
        #expect(try g.currentEpoch == 2 && g.lastOpDigest == win.digest())
        #expect(g.role(of: c.id) == .member, "the promotion on the loser is gone")
        #expect(g.digest(forEpoch: 3) == nil)
        // A late op built on the loser is dropped without a warning, not reported as an equivocation.
        let late = try Self.sign(a, g, .rename(newName: "late"), epoch: 3, parent: try lose.digest())
        let (lateOut, lateSx) = Self.apply(&g, late)
        #expect(lateOut == .rejectedLostFork(epoch: 3))
        #expect(lateSx.equivocationEpoch == nil)
        // An op on a parent nobody ever saw is still an equivocation.
        let stranger = try Self.sign(a, g, .rename(newName: "stranger"), epoch: 3, parent: Data(repeating: 9, count: 32))
        #expect(Self.apply(&g, stranger).0 == .rejectedEquivocation(epoch: 3))
    }

    /// A group where a member holds the loser of a contested epoch 2 (a rename), and the signed reissue of that loser on top of
    /// the winner (what the loser's operator sends after the take back: same kind, same target, epoch 3).
    private struct Reissue {
        var holder: ChatGroup
        let win: GroupOp
        let lose: GroupOp
        let again: GroupOp
        let loserBy: Party
        let otherAdmin: Party
        let newName: String
    }

    private static func reissueScenario(_ a: Party, _ b: Party, _ c: Party) throws -> Reissue {
        let g0 = try base(a, b, c)
        let (win, lose) = try contest(a, b, g0)
        let loserIsA = lose.operatorIdentity == a.id
        let loserBy = loserIsA ? a : b
        guard case let .rename(newName) = lose.kind else { throw GroupForkTestError.unexpected }
        var atWinner = g0
        #expect(apply(&atWinner, win).0 == .applied(epoch: 2))
        let again = try sign(loserBy, atWinner, .rename(newName: newName))
        var holder = g0
        #expect(apply(&holder, lose).0 == .applied(epoch: 2))
        return Reissue(holder: holder, win: win, lose: lose, again: again, loserBy: loserBy, otherAdmin: loserIsA ? b : a, newName: newName)
    }

    private enum GroupForkTestError: Error { case unexpected }

    @Test("a reissue that arrives before the winner is parked and applies on it")
    func reissueBeforeWinnerIsParked() throws {
        for _ in 0..<4 {
            var r = try Self.reissueScenario(Party(), Party(), Party())
            let (out, sx) = Self.apply(&r.holder, r.again)
            #expect(out == .queued(epoch: 3))
            #expect(sx.equivocationEpoch == nil)
            #expect(Self.apply(&r.holder, r.win).0 == .applied(epoch: 2))
            #expect(try r.holder.currentEpoch == 3 && r.holder.lastOpDigest == r.again.digest())
            #expect(r.holder.pendingOps.isEmpty)
        }
    }

    @Test("a parked reissue is dropped silently when another op is applied at its epoch")
    func parkedReissueDroppedByOtherOp() throws {
        let (a, b, c) = try (Party(), Party(), Party())
        var r = try Self.reissueScenario(a, b, c)
        #expect(Self.apply(&r.holder, r.again).0 == .queued(epoch: 3))
        let third = try Self.sign(a, r.holder, .rename(newName: "third"))
        let (out, sx) = Self.apply(&r.holder, third)
        #expect(out == .applied(epoch: 3))
        #expect(sx.equivocationEpoch == nil)
        #expect(try r.holder.lastOpDigest == third.digest() && r.holder.displayName == "third")
        #expect(r.holder.pendingOps.isEmpty)
    }

    @Test("a parked reissue is dropped with a warning when replayed on the loser branch")
    func parkedReissueWarnsWhenReplayedAtItsParentEpoch() throws {
        var r = try Self.reissueScenario(Party(), Party(), Party())
        #expect(Self.apply(&r.holder, r.again).0 == .queued(epoch: 3))
        var sx = ChatGroup.ApplySideEffects()
        r.holder.replayPending(sideEffects: &sx)
        #expect(sx.equivocationEpoch == 3)
        #expect(r.holder.pendingOps.isEmpty)
        #expect(r.holder.currentEpoch == 2)
    }

    @Test("a parked reissue of an admin the winner demotes is refused when the winner arrives")
    func parkedReissueOfDemotedAdminRefused() throws {
        let (a, b, c) = try (Party(), Party(), Party())
        let g0 = try Self.base(a, b, c)
        let lose = try Self.sign(b, g0, .rename(newName: "from b"))
        let win = try Self.sign(a, g0, .demoteAdmin(peerId: b.id))
        var atWinner = g0
        #expect(Self.apply(&atWinner, win).0 == .applied(epoch: 2))
        let again = try Self.sign(b, atWinner, .rename(newName: "from b"))
        var holder = g0
        #expect(Self.apply(&holder, lose).0 == .applied(epoch: 2))
        #expect(Self.apply(&holder, again).0 == .queued(epoch: 3))
        let (out, sx) = Self.apply(&holder, win)
        #expect(out == .applied(epoch: 2))
        #expect(sx.equivocationEpoch == nil)
        #expect(try holder.currentEpoch == 2 && holder.lastOpDigest == win.digest())
        #expect(holder.displayName == "team")
        #expect(holder.role(of: b.id) == .member)
        #expect(holder.pendingOps.isEmpty)
    }

    @Test("reissues on unknown parents stay within the per operator queue limit")
    func reissuesRespectQueueLimit() throws {
        var r = try Self.reissueScenario(Party(), Party(), Party())
        for i in 0..<(ChatGroup.pendingOpsPerOperatorCap + 20) {
            let y = try Self.sign(r.loserBy, r.holder, .rename(newName: r.newName), epoch: 3, parent: Data(repeating: UInt8(i + 1), count: 32))
            #expect(Self.apply(&r.holder, y).0 == .queued(epoch: 3))
        }
        #expect(r.holder.pendingOps.count == ChatGroup.pendingOpsPerOperatorCap)
        #expect(try r.holder.currentEpoch == 2 && r.holder.lastOpDigest == r.lose.digest())
    }

    @Test("only the reissue itself is parked, anything else on an unknown parent is an equivocation")
    func onlyTheReissueIsParked() throws {
        for _ in 0..<2 {
            let (a, b, c) = try (Party(), Party(), Party())
            let r = try Self.reissueScenario(a, b, c)
            let onWinner = try r.win.digest()
            let ops = try [
                Self.sign(r.loserBy, r.holder, .rename(newName: r.newName + " 2"), epoch: 3, parent: onWinner),
                Self.sign(r.loserBy, r.holder, .promoteAdmin(peerId: c.id), epoch: 3, parent: onWinner),
                Self.sign(r.loserBy, r.holder, .rotateSenderKey(newDistributionId: UUID()), epoch: 3, parent: onWinner),
                Self.sign(r.otherAdmin, r.holder, .rename(newName: r.newName), epoch: 3, parent: onWinner),
            ]
            for op in ops {
                var g = r.holder
                #expect(Self.apply(&g, op).0 == .rejectedEquivocation(epoch: 3))
                #expect(g.pendingOps.isEmpty)
            }
            // Without the held state the reissue itself is an equivocation.
            var restarted = r.holder
            restarted.undo = UndoLog()
            #expect(Self.apply(&restarted, r.again).0 == .rejectedEquivocation(epoch: 3))
        }
    }

    @Test("a reissue on a parent that never comes is parked and never applied")
    func reissueOnMissingParentNeverApplied() throws {
        var r = try Self.reissueScenario(Party(), Party(), Party())
        let stranger = try Self.sign(r.loserBy, r.holder, .rename(newName: r.newName), epoch: 3, parent: Data(repeating: 9, count: 32))
        #expect(Self.apply(&r.holder, stranger).0 == .queued(epoch: 3))
        #expect(try r.holder.currentEpoch == 2 && r.holder.lastOpDigest == r.lose.digest())
        let next = try Self.sign(r.loserBy, r.holder, .rename(newName: "real"))
        #expect(Self.apply(&r.holder, next).0 == .applied(epoch: 3))
        #expect(r.holder.displayName == "real")
        #expect(r.holder.pendingOps.isEmpty)
    }

    @Test("taking away authority outranks anything signed at the same epoch")
    func class0Outranks() throws {
        for _ in 0..<4 {
            let (a, b, c) = try (Party(), Party(), Party())
            let g0 = try Self.base(a, b, c)
            // a removes b; b renames at the same epoch. Whatever the digests say, the removal wins.
            let removal = try Self.sign(a, g0, .removeMember(peerId: b.id))
            let renameB = try Self.sign(b, g0, .rename(newName: "b stays"))
            let removalClass = try Self.rank(removal, in: g0).cls, renameClass = try Self.rank(renameB, in: g0).cls
            #expect(removalClass == 0 && renameClass == 1)
            var one = g0
            #expect(Self.apply(&one, removal).0 == .applied(epoch: 2))
            #expect(Self.apply(&one, renameB).0 == .rejectedLostFork(epoch: 2))
            var two = g0
            #expect(Self.apply(&two, renameB).0 == .applied(epoch: 2))
            let (out, sx) = Self.apply(&two, removal)
            #expect(out == .applied(epoch: 2))
            #expect(sx.reorgEpoch == 2)
            #expect(one.lastOpDigest == two.lastOpDigest)
            #expect(two.members.contains { $0.peerId == b.id && $0.status == .removed })
        }
    }

    @Test("a contesting op that does not apply changes nothing")
    func badContestChangesNothing() throws {
        let (a, b, c) = try (Party(), Party(), Party())
        let g0 = try Self.base(a, b, c)
        // c is no admin: a rename of c with a lower rank than ours must not take our op back. Both ops are made fresh on
        // every try, so each try finds a lower one with probability 1/2 (a fixed `ours` with a very small digest made the
        // old loop run on and fail the bound, seen in CI on 2026-12-03).
        var pair: (ours: GroupOp, byC: GroupOp)?
        for i in 0..<64 {
            let ours = try Self.sign(a, g0, .rename(newName: "ours \(i)"))
            let byC = try Self.sign(c, g0, .rename(newName: "c \(i)"))
            if byteLexLess(try byC.digest(), try ours.digest()) {
                pair = (ours, byC)
                break
            }
        }
        let (ours, byC) = try #require(pair)
        var g = g0
        #expect(Self.apply(&g, ours).0 == .applied(epoch: 2))
        let before = g
        let (out, sx) = Self.apply(&g, byC)
        #expect(out == .rejectedAuthorization)
        #expect(sx.reorgEpoch == nil)
        // An op that wins the contest but whose mutation fails (the member is not in the group) changes nothing either.
        var h = g0
        let heldByB = try Self.sign(b, g0, .rename(newName: "held"))
        #expect(Self.apply(&h, heldByB).0 == .applied(epoch: 2))
        let heldState = h
        let x = try Party()
        let bad = try Self.sign(a, g0, .removeMember(peerId: x.id))
        #expect(Self.apply(&h, bad).0 == .rejectedMalformed("member not in group"))
        #expect(h.currentEpoch == heldState.currentEpoch && h.lastOpDigest == heldState.lastOpDigest)
        #expect(h.displayName == heldState.displayName && h.members == heldState.members && h.undo.epochs == heldState.undo.epochs)
        // A forged signature is refused before any epoch logic.
        var forgedBytes = try Self.sign(b, g0, .rename(newName: "forged")).encoded()
        forgedBytes[forgedBytes.count - 1] ^= 1
        let forged = try #require(GroupOp.decode(forgedBytes))
        #expect(Self.apply(&g, forged).0 == .rejectedSignature)
    }

    @Test("without the state to go back to a contest stays an equivocation")
    func noUndoStateIsEquivocation() throws {
        let (a, b, c) = try (Party(), Party(), Party())
        let g0 = try Self.base(a, b, c)
        let (win, lose) = try Self.contest(a, b, g0)
        var g = g0
        #expect(Self.apply(&g, lose).0 == .applied(epoch: 2))
        // After a restart the undo points are gone: they are memory only and never stored.
        g.undo = UndoLog()
        let (out, sx) = Self.apply(&g, win)
        #expect(out == .rejectedEquivocation(epoch: 2))
        #expect(sx.equivocationEpoch == 2)
        // More than undoDepth ops later the contested epoch is out of reach too.
        var h = g0
        #expect(Self.apply(&h, lose).0 == .applied(epoch: 2))
        for i in 0...ChatGroup.undoDepth {
            let n = try Self.sign(a, h, .rename(newName: "n\(i)"))
            guard case .applied = Self.apply(&h, n).0 else { Issue.record("rename \(i) rejected"); return }
        }
        #expect(h.undo.epochs.count == ChatGroup.undoDepth)
        #expect(Self.apply(&h, win).0 == .rejectedEquivocation(epoch: 2))
        // The undo log is not part of what is stored.
        let stored = try JSONEncoder().encode(h)
        let back = try JSONDecoder().decode(ChatGroup.self, from: stored)
        #expect(back.undo.points.isEmpty && back.undo.lost.isEmpty)
    }

    @Test("a flood of ops signed by throwaway keys does not displace a genuine parked op")
    func floodDoesNotDisplace() throws {
        let (a, b, c) = try (Party(), Party(), Party())
        let g0 = try Self.base(a, b, c)
        var g = g0
        // The genuine op for epoch 4 arrives before epoch 3 (a member's rotation, signed by member c).
        let genuine = try Self.sign(c, g, .rotateSenderKey(newDistributionId: UUID()), epoch: 4, parent: Data(repeating: 1, count: 32), root: Data(repeating: 2, count: 32))
        #expect(Self.apply(&g, genuine).0 == .queued(epoch: 4))
        #expect(g.pendingOps.count == 1)
        // 400 ops of throwaway keys (40 keys with 10 ops each), then a genuine op of admin b.
        for _ in 0..<40 {
            let t = try Party()
            for e in 0..<10 {
                let op = try Self.sign(t, g, .rename(newName: "flood \(e)"), epoch: UInt64(5 + e), parent: Data(repeating: 1, count: 32), root: Data(repeating: 2, count: 32))
                #expect(Self.apply(&g, op).0 == .queued(epoch: UInt64(5 + e)), "queued is reported even when the queue refused it")
            }
        }
        let unknown = g.pendingOps.compactMap { GroupOp.decode($0) }.filter { !g.operatorMayQueue($0) }.count
        #expect(unknown <= ChatGroup.pendingUnknownOperatorOpsCap, "the flood took \(unknown) slots")
        #expect(g.pendingOps.count <= ChatGroup.pendingUnknownOperatorOpsCap + 1)
        #expect(g.pendingOps.contains(try genuine.encoded()), "the genuine op is still parked")
        let byB = try Self.sign(b, g, .rename(newName: "genuine"), epoch: 6, parent: Data(repeating: 1, count: 32), root: Data(repeating: 2, count: 32))
        let before = g.pendingOps.count
        #expect(Self.apply(&g, byB).0 == .queued(epoch: 6))
        #expect(g.pendingOps.count == before + 1, "a member's op still finds a slot after the flood")
    }

    @Test("a key the group does not know yet gets the small lane, and a parked AddMember of an admin opens the big one")
    func smallLane() throws {
        let (a, b, c) = try (Party(), Party(), Party())
        let g0 = try Self.base(a, b, c)
        let d = try Party()
        var g = g0
        let junk = Data(repeating: 1, count: 32)
        for e in 6..<13 {
            let byD = try Self.sign(d, g0, .rename(newName: "by d"), epoch: UInt64(e), parent: junk, root: junk)
            #expect(Self.apply(&g, byD).0 == .queued(epoch: UInt64(e)))
        }
        #expect(g.pendingOps.count == ChatGroup.pendingUnknownPerOperatorCap, "four per unknown key")
        let addD = try Self.sign(a, g0, .addMember(peerId: d.id, role: .member, displayName: "D"), epoch: 4, parent: junk, root: junk)
        #expect(Self.apply(&g, addD).0 == .queued(epoch: 4))
        let again = try Self.sign(d, g0, .rename(newName: "known now"), epoch: 13, parent: junk, root: junk)
        #expect(Self.apply(&g, again).0 == .queued(epoch: 13))
        #expect(g.pendingOps.count == ChatGroup.pendingUnknownPerOperatorCap + 2)
        // An AddMember of a plain member opens nothing.
        let e = try Party()
        let addE = try Self.sign(c, g0, .addMember(peerId: e.id, role: .member, displayName: "E"), epoch: 5, parent: junk, root: junk)
        #expect(Self.apply(&g, addE).0 == .queued(epoch: 5))
        let byE = try Self.sign(e, g0, .rename(newName: "e"), epoch: 14, parent: junk, root: junk)
        #expect(Self.apply(&g, byE).0 == .queued(epoch: 14))
        #expect(!g.operatorMayQueue(byE), "e is named by the AddMember of a member, not of an admin")
        // The queue holds no Create, and a copy is parked once.
        let count = g.pendingOps.count
        let create = try Self.sign(a, g0, .create(name: "again", initialMembers: [GroupOpInitialMember(peerId: a.id, role: .admin, displayName: "")]), epoch: 20, parent: junk, root: junk)
        #expect(Self.apply(&g, create).0 == .queued(epoch: 20))
        #expect(Self.apply(&g, addD).0 == .queued(epoch: 4))
        #expect(g.pendingOps.count == count)
    }

    // MARK: resync

    private static func snapshotBody(_ signer: Party, _ g: ChatGroup) throws -> Data {
        let unsigned = GroupBootstrap(
            groupId: g.id, displayName: g.displayName, members: g.members, currentEpoch: g.currentEpoch, lastOpDigest: g.lastOpDigest,
            operatorIdentity: signer.id, timestampMillis: 9_999, memberSetRoot: g.memberSetRoot, signature: Data(repeating: 0, count: 64)
        )
        let sig = try signer.session.identitySign(try unsigned.encodedHeader(), contextTag: Session.SignatureContext.groupBootstrap)
        let b = GroupBootstrap(
            groupId: unsigned.groupId, displayName: unsigned.displayName, members: unsigned.members, currentEpoch: unsigned.currentEpoch,
            lastOpDigest: unsigned.lastOpDigest, operatorIdentity: unsigned.operatorIdentity, timestampMillis: unsigned.timestampMillis,
            memberSetRoot: unsigned.memberSetRoot, signature: sig
        )
        return GroupEnvelope.encodeBootstrap(groupId: g.id, bootstrapBytes: try b.encoded())
    }

    @Test("a resync heals a group that forked and keeps the local chains")
    func resyncHeals() throws {
        let (a, b, c) = try (Party(), Party(), Party())
        let g0 = try Self.base(a, b, c)
        let (win, lose) = try Self.contest(a, b, g0, loserDigestHigher: true)
        // a took the winner, c the loser; c lost its undo points (a restart), so for the fork rule the split is permanent.
        var ga = g0
        _ = Self.apply(&ga, win)
        var gc = g0
        _ = Self.apply(&gc, lose)
        gc.undo = UndoLog()
        gc.setMemberDistId(UUID(dataBytes: Data(repeating: 4, count: 16)), for: b.id)
        let mine = UUID(dataBytes: Data(repeating: 5, count: 16))
        gc.myCurrentDistributionId = mine
        gc.pendingInvitation = false
        #expect(ga.lastOpDigest != gc.lastOpDigest)
        #expect(Self.apply(&gc, win).0 == .rejectedEquivocation(epoch: 2))
        // The loser's side cannot pull the winner's side over: its snapshot is not newer (same epoch, higher digest).
        var gaCopy = ga
        let fromB = try Self.snapshotBody(b, gc)
        #expect(gaCopy.evaluateIncomingResync(payload: fromB, sender: b.id, local: a.id, operatorIsContact: { $0 == b.id }).drop == .notNewer)
        // The winner's snapshot heals c.
        let body = try Self.snapshotBody(a, ga)
        let verdict = gc.evaluateIncomingResync(payload: body, sender: a.id, local: c.id, operatorIsContact: { $0 == a.id })
        let sx = try #require(try? verdict.get())
        #expect(gc.currentEpoch == ga.currentEpoch && gc.lastOpDigest == ga.lastOpDigest && gc.displayName == ga.displayName)
        #expect(gc.myCurrentDistributionId == mine, "the own chain stays")
        #expect(gc.memberDistributionIds[b.id] == UUID(dataBytes: Data(repeating: 4, count: 16)), "the chain of a member who stays is kept")
        #expect(gc.recentOpDigests.count == 1 && gc.undo.points.isEmpty)
        #expect(!sx.requestSelfChainClear && sx.newActiveMembers.isEmpty)
        // The chain goes on from the snapshot: the next op of a applies on both.
        let next = try Self.sign(a, ga, .rename(newName: "after the heal"))
        #expect(Self.apply(&ga, next).0 == .applied(epoch: 3))
        #expect(Self.apply(&gc, next).0 == .applied(epoch: 3))
        #expect(ga.lastOpDigest == gc.lastOpDigest)
        // A second copy of the snapshot is nothing new.
        #expect(gc.evaluateIncomingResync(payload: body, sender: a.id, local: c.id, operatorIsContact: { $0 == a.id }).drop == .notNewer)
    }

    @Test("a resync is taken from an admin we know and only when it outranks our state")
    func resyncRefusals() throws {
        let (a, b, c) = try (Party(), Party(), Party())
        let g0 = try Self.base(a, b, c)
        var ga = g0
        for i in 0..<2 {
            _ = Self.apply(&ga, try Self.sign(a, ga, .rename(newName: "r\(i)")))
        }
        let body = try Self.snapshotBody(a, ga)
        let isA: (Data) -> Bool = { $0 == a.id }
        var gc = g0
        _ = try #require(try? gc.evaluateIncomingResync(payload: body, sender: a.id, local: c.id, operatorIsContact: isA).get())
        #expect(gc.currentEpoch == 3 && gc.displayName == "r1")
        // Refusals, in check order.
        gc = g0
        #expect(gc.evaluateIncomingResync(payload: body.prefix(10), sender: a.id, local: c.id, operatorIsContact: isA).drop == .malformedBody)
        #expect(gc.evaluateIncomingResync(payload: body, sender: b.id, local: c.id, operatorIsContact: isA).drop == .senderNotOperator)
        #expect(gc.evaluateIncomingResync(payload: body, sender: a.id, local: c.id, operatorIsContact: { _ in false }).drop == .operatorNotContact)
        var tampered = body
        tampered[tampered.count - 3] ^= 1
        #expect(gc.evaluateIncomingResync(payload: tampered, sender: a.id, local: c.id, operatorIsContact: isA).drop == .badSignature)
        // c is no admin: his snapshot is refused for what the snapshot itself says.
        var gaCopy = ga
        let byC = try Self.snapshotBody(c, ga)
        #expect(gaCopy.evaluateIncomingResync(payload: byC, sender: c.id, local: a.id, operatorIsContact: { $0 == c.id }).drop == .operatorNotActiveAdmin)
        // An admin of the snapshot who is no admin in OUR state (we removed him): refused.
        var removedHere = g0
        let removal = try Self.sign(a, removedHere, .removeMember(peerId: b.id))
        #expect(Self.apply(&removedHere, removal).0 == .applied(epoch: 2))
        var gb = g0
        _ = Self.apply(&gb, try Self.sign(b, gb, .rename(newName: "b's")))
        let fromB = try Self.snapshotBody(b, gb)
        #expect(removedHere.evaluateIncomingResync(payload: fromB, sender: b.id, local: c.id, operatorIsContact: { $0 == b.id }).drop == .operatorNotAdminHere)
        // An older snapshot is not newer, a snapshot without us is refused.
        gaCopy = ga
        #expect(gaCopy.evaluateIncomingResync(payload: try Self.snapshotBody(a, g0), sender: a.id, local: c.id, operatorIsContact: isA).drop == .notNewer)
        let stranger = try Party()
        gc = g0
        #expect(gc.evaluateIncomingResync(payload: body, sender: a.id, local: stranger.id, operatorIsContact: isA).drop == .localNotListed)
    }

    @Test("a resync that removes the local user asks for the chain to go, one that removes someone else for a rotation")
    func resyncRemovals() throws {
        let (a, b, c) = try (Party(), Party(), Party())
        let g0 = try Self.base(a, b, c)
        var ga = g0
        _ = Self.apply(&ga, try Self.sign(a, ga, .removeMember(peerId: c.id)))
        let body = try Self.snapshotBody(a, ga)
        var gc = g0
        gc.myCurrentDistributionId = UUID()
        let sx = try #require(try? gc.evaluateIncomingResync(payload: body, sender: a.id, local: c.id, operatorIsContact: { $0 == a.id }).get())
        #expect(sx.requestSelfChainClear)
        #expect(gc.members.contains { $0.peerId == c.id && $0.status == .removed })
        var gb = g0
        let sxB = try #require(try? gb.evaluateIncomingResync(payload: body, sender: a.id, local: b.id, operatorIsContact: { $0 == a.id }).get())
        #expect(sxB.requestSelfRotation && !sxB.requestSelfChainClear)
    }

    // MARK: requests and rules of the store

    @Test("a request is satisfied by the state of the group, and a Create by the group existing")
    func requestSatisfied() throws {
        let (a, b, c) = try (Party(), Party(), Party())
        var g = try Self.base(a, b, c)
        #expect(GroupRequestRules.satisfied(group: nil, kind: .rename(newName: "x")) == false)
        #expect(GroupRequestRules.satisfied(group: g, kind: .create(name: "t", initialMembers: [])))
        #expect(GroupRequestRules.satisfied(group: g, kind: .removeMember(peerId: c.id)) == false)
        #expect(GroupRequestRules.satisfied(group: g, kind: .addMember(peerId: c.id, role: .member, displayName: "C")))
        #expect(GroupRequestRules.satisfied(group: g, kind: .promoteAdmin(peerId: b.id)))
        #expect(GroupRequestRules.satisfied(group: g, kind: .demoteAdmin(peerId: b.id)) == false)
        _ = Self.apply(&g, try Self.sign(a, g, .removeMember(peerId: c.id)))
        _ = Self.apply(&g, try Self.sign(a, g, .rename(newName: "new")))
        #expect(GroupRequestRules.satisfied(group: g, kind: .removeMember(peerId: c.id)))
        #expect(GroupRequestRules.satisfied(group: g, kind: .addMember(peerId: c.id, role: .member, displayName: "C")) == false)
        #expect(GroupRequestRules.satisfied(group: g, kind: .rename(newName: "new")))
    }
}

private extension Result where Success == ChatGroup.ApplySideEffects, Failure == ResyncDrop {
    /// Why the snapshot was refused, nil when it was taken.
    var drop: ResyncDrop? {
        if case let .failure(d) = self { d } else { nil }
    }
}
