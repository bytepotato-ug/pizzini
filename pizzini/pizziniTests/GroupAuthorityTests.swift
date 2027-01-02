import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// The rank of concurrent group operations and the hierarchy of the admins (docs/PROTOCOL.md 13.3). An op signed at an epoch
/// that already has one is ranked by (tier, seniority of the operator in the state before, class, digest), and the
/// operator has to be allowed to sign the op in that state. The digest is the one thing a signer can grind by signing
/// again, so every walk here runs with a loser whose digest is lower and with one whose digest is higher than the
/// winner's, and in both orders of arrival. Mirrors the walks F1 to F19 of the shared design for the Rust core.
@Suite("Groups: authority of concurrent operations")
struct GroupAuthorityTests {
    private struct Party {
        let session: Session
        let id: Data
        init() throws {
            session = try Session()
            id = try session.identityPublic()
        }
    }

    private static let gid = Data(repeating: 7, count: 16)

    /// The parties of a test group. `a` creates the group; `b` and `c` are initial members, `b.id < c.id` so that `b`
    /// is the senior of the two; `d` is added as admin after the promotion of `b`, `x` as member after `d`.
    private struct Cast {
        let a: Party, b: Party, c: Party, d: Party, x: Party
        /// A creates the group, B and C are initial members, A promotes B (epoch 1): admins A and B, member C.
        let g1: ChatGroup
        /// G1 plus D (admin, epoch 2) and X (member, epoch 3), all added by A. Epoch 3.
        let g2: ChatGroup

        init() throws {
            a = try Party()
            let (p, q) = try (Party(), Party())
            (b, c) = byteLexLess(p.id, q.id) ? (p, q) : (q, p)
            d = try Party()
            x = try Party()
            let create = try realSignedCreate(
                by: a.session, groupId: GroupAuthorityTests.gid, name: "team",
                members: [(a.id, .admin, ""), (b.id, .member, "B"), (c.id, .member, "C")],
            )
            var g = try #require(ChatGroup.create(fromCreate: create, signedBytes: create.encoded(), localIdentityPub: a.id))
            g.pendingInvitation = false
            #expect(g.apply(try GroupAuthorityTests.sign(a, g, .promoteAdmin(peerId: b.id))) == .applied(epoch: 1))
            g1 = g
            #expect(g.apply(try GroupAuthorityTests.sign(a, g, .addMember(peerId: d.id, role: .admin, displayName: "D"))) == .applied(epoch: 2))
            #expect(g.apply(try GroupAuthorityTests.sign(a, g, .addMember(peerId: x.id, role: .member, displayName: "X"))) == .applied(epoch: 3))
            g2 = g
        }
    }

    private static func sign(_ who: Party, _ g: ChatGroup, _ kind: GroupOpKind, epoch: UInt64? = nil, parent: Data? = nil) throws -> GroupOp {
        try realSignedOp(
            by: who.session, groupId: g.id, epoch: epoch ?? g.currentEpoch + 1, parent: parent ?? g.lastOpDigest,
            kind: kind, priorMemberSetRoot: g.memberSetRoot,
        )
    }

    /// Signs again until the digest of the op is below (or above) the one of `other`: what an attacker does to a
    /// digest tie break. The signature is randomised, so every try gives a fresh digest. The chance of a hit per try is
    /// the position of the target digest in the digest space, so a target that lands near the edge (about one in two
    /// hundred) needs several hundred tries; the limit leaves room for that instead of failing the run.
    private static func ground(_ who: Party, _ g: ChatGroup, _ kind: GroupOpKind, below other: GroupOp, epoch: UInt64? = nil, parent: Data? = nil, lower: Bool) throws -> GroupOp {
        let target = try other.digest()
        for _ in 0..<4000 {
            let op = try sign(who, g, kind, epoch: epoch, parent: parent)
            if try lower == byteLexLess(op.digest(), target) { return op }
        }
        throw GroundError.exhausted
    }

    private enum GroundError: Error { case exhausted }

    private static func apply(_ g: inout ChatGroup, _ op: GroupOp) -> (out: ChatGroup.ApplyOutcome, sx: ChatGroup.ApplySideEffects) {
        var sx = ChatGroup.ApplySideEffects()
        let out = g.apply(op, sideEffects: &sx)
        return (out, sx)
    }

    private static func isRemoved(_ g: ChatGroup, _ p: Party) -> Bool {
        g.members.contains { $0.peerId == p.id && $0.status == .removed }
    }

    // MARK: pure functions

    private static func peer(_ n: UInt8) -> Data { Data([5]) + Data(repeating: n, count: 32) }

    /// The rows G2 of the shared design: A founder admin, B admin, C member, D admin (joined 2), X member (joined 4).
    private static let rowsA = peer(1), rowsB = peer(2), rowsC = peer(3), rowsD = peer(4), rowsX = peer(5)
    private static func rows() -> [GroupMember] {
        [
            GroupMember(peerId: rowsA, displayName: "", role: .admin, joinedAtEpoch: 0, status: .active, addedBy: rowsA),
            GroupMember(peerId: rowsB, displayName: "", role: .admin, joinedAtEpoch: 0, status: .active, addedBy: rowsA),
            GroupMember(peerId: rowsC, displayName: "", role: .member, joinedAtEpoch: 0, status: .active, addedBy: rowsA),
            GroupMember(peerId: rowsD, displayName: "", role: .admin, joinedAtEpoch: 2, status: .active, addedBy: rowsA),
            GroupMember(peerId: rowsX, displayName: "", role: .member, joinedAtEpoch: 4, status: .active, addedBy: rowsA),
        ]
    }

    @Test("seniority orders the founder before the initial members before the later ones")
    func seniorityOrder() throws {
        let r = Self.rows()
        let s = [Self.rowsA, Self.rowsB, Self.rowsC, Self.rowsD, Self.rowsX].map { memberSeniority(rows: r, of: $0) }
        #expect(s[0] == MemberSeniority(joinedAtEpoch: 0, flag: 0, peer: Self.rowsA))
        #expect(s[1] == MemberSeniority(joinedAtEpoch: 0, flag: 1, peer: Self.rowsB))
        for i in 0..<4 {
            let (older, younger) = try (#require(s[i]), #require(s[i + 1]))
            #expect(older.isLess(than: younger))
        }
        // A removed member and a stranger have none; a row without `addedBy` counts as not the founder.
        var removed = r
        removed[2].status = .removed
        #expect(memberSeniority(rows: removed, of: Self.rowsC) == nil)
        #expect(memberSeniority(rows: r, of: Self.peer(9)) == nil)
        var legacy = r
        legacy[0].addedBy = nil
        #expect(memberSeniority(rows: legacy, of: Self.rowsA)?.flag == 1)
    }

    @Test("who may sign what: the table of the hierarchy")
    func authorisationTable() {
        let r = Self.rows()
        let (a, b, c, d, x) = (Self.rowsA, Self.rowsB, Self.rowsC, Self.rowsD, Self.rowsX)
        func ok(_ op: Data, _ kind: GroupOpKind) -> Bool { authorisedIn(rows: r, operatorIdentity: op, kind: kind) }
        #expect(ok(a, .removeMember(peerId: b)) && ok(a, .removeMember(peerId: d)) && ok(a, .demoteAdmin(peerId: d)) && ok(a, .removeMember(peerId: c)))
        #expect(!ok(b, .removeMember(peerId: a)) && !ok(b, .demoteAdmin(peerId: a)))
        #expect(ok(b, .removeMember(peerId: d)) && ok(b, .removeMember(peerId: c)))
        #expect(!ok(d, .removeMember(peerId: a)) && !ok(d, .removeMember(peerId: b)) && !ok(d, .demoteAdmin(peerId: b)))
        #expect(ok(d, .removeMember(peerId: c)) && ok(d, .removeMember(peerId: d)) && ok(d, .demoteAdmin(peerId: d)))
        #expect(ok(a, .promoteAdmin(peerId: c)) && ok(a, .promoteAdmin(peerId: x)))
        #expect(ok(b, .promoteAdmin(peerId: c)))
        #expect(!ok(d, .promoteAdmin(peerId: c)))
        #expect(ok(d, .promoteAdmin(peerId: x)))
        #expect(ok(c, .rotateSenderKey(newDistributionId: UUID())))
        #expect(!ok(c, .removeMember(peerId: d)) && !ok(c, .addMember(peerId: Self.peer(9), role: .member, displayName: "")) && !ok(c, .rename(newName: "n")))
        #expect(!ok(Self.peer(9), .rotateSenderKey(newDistributionId: UUID())))
        #expect(!ok(a, .create(name: "n", initialMembers: [])))
    }

    @Test("rank: tier, then seniority, then class, then digest")
    func rankOrder() throws {
        let r = Self.rows()
        let (a, b, d) = (Self.rowsA, Self.rowsB, Self.rowsD)
        func rank(_ op: Data, _ kind: GroupOpKind, _ digest: UInt8) throws -> ForkRank {
            let o = GroupOp(
                groupId: Self.gid, epoch: 2, parentDigest: Data(repeating: 0, count: 32), operatorIdentity: op,
                timestampMillis: 0, priorMemberSetRoot: Data(repeating: 0, count: 32), kind: kind, signature: Data(repeating: 0, count: GroupOp.signatureSize),
            )
            return try #require(ChatGroup.forkRank(rows: r, op: o, digest: Data(repeating: digest, count: 32)))
        }
        let rename = GroupOpKind.rename(newName: "n"), remove = GroupOpKind.removeMember(peerId: Self.rowsX)
        // Seniority before the digest, and before the class.
        #expect(try rank(a, remove, 0x22).isLess(than: rank(b, remove, 0x11)))
        #expect(try rank(b, rename, 0xFF).isLess(than: rank(d, remove, 0x00)))
        // The tier before the seniority: a member who is older than an admin still loses.
        #expect(try rank(Self.rowsC, .rotateSenderKey(newDistributionId: UUID()), 0).isLess(than: rank(d, rename, 0xFF)) == false)
        #expect(try rank(d, rename, 0xFF).isLess(than: rank(Self.rowsC, .rotateSenderKey(newDistributionId: UUID()), 0)))
        // Same operator: class before the digest, the digest last.
        #expect(try rank(b, remove, 0xFF).isLess(than: rank(b, rename, 0x00)))
        #expect(try rank(b, remove, 0x01).isLess(than: rank(b, remove, 0x02)))
        // Nobody who is not an active member has a rank.
        let none = GroupOp(
            groupId: Self.gid, epoch: 2, parentDigest: Data(repeating: 0, count: 32), operatorIdentity: Self.peer(9),
            timestampMillis: 0, priorMemberSetRoot: Data(repeating: 0, count: 32), kind: rename, signature: Data(repeating: 0, count: GroupOp.signatureSize),
        )
        #expect(ChatGroup.forkRank(rows: r, op: none, digest: Data(repeating: 0, count: 32)) == nil)
    }

    // MARK: walks

    /// F1: two admins remove each other at one epoch. The senior one wins in every order, whatever the digests are, and the
    /// removed admin cannot turn his removal around.
    @Test("F1: the junior admin cannot undo his removal by removing his remover")
    func f1MutualRemoval() throws {
        let k = try Cast()
        for lower in [true, false] {
            let x = try Self.sign(k.a, k.g1, .removeMember(peerId: k.b.id))
            let y = try Self.ground(k.b, k.g1, .removeMember(peerId: k.a.id), below: x, lower: lower)
            for order in [[x, y], [y, x]] {
                var g = k.g1
                for op in order {
                    let r = Self.apply(&g, op)
                    if op == y { #expect(r.out == .rejectedAuthorization) } else { #expect(r.out == .applied(epoch: 2)) }
                    #expect(r.sx.reorgEpoch == nil)
                }
                #expect(try g.currentEpoch == 2 && g.lastOpDigest == x.digest())
                #expect(Self.isRemoved(g, k.b) && g.role(of: k.a.id) == .admin && g.displayName == "team")
            }
        }
    }

    /// F2: the removal also beats anything the removed admin signs at that epoch.
    @Test("F2: a removal outranks a rename of the removed admin in both orders")
    func f2RemovalBeatsRename() throws {
        let k = try Cast()
        for lower in [true, false] {
            let x = try Self.sign(k.a, k.g1, .removeMember(peerId: k.b.id))
            let y = try Self.ground(k.b, k.g1, .rename(newName: "b stays"), below: x, lower: lower)
            var first = k.g1
            #expect(Self.apply(&first, x).out == .applied(epoch: 2))
            let late = Self.apply(&first, y)
            #expect(late.out == .rejectedLostFork(epoch: 2))
            var second = k.g1
            #expect(Self.apply(&second, y).out == .applied(epoch: 2))
            let r = Self.apply(&second, x)
            #expect(r.out == .applied(epoch: 2))
            #expect(r.sx.reorgEpoch == 2)
            #expect(r.sx.undoneOps == [try y.encoded()])
            for g in [first, second] {
                #expect(try g.displayName == "team" && Self.isRemoved(g, k.b) && g.lastOpDigest == x.digest())
            }
        }
    }

    /// F3 and the second finding: a plain member rotating his key must not displace an admin op of the same epoch.
    @Test("F3: a member's key rotation never displaces an admin's op")
    func f3MemberRotationLoses() throws {
        let k = try Cast()
        let kinds: [GroupOpKind] = [.rename(newName: "neu"), .addMember(peerId: k.x.id, role: .member, displayName: "X"), .promoteAdmin(peerId: k.c.id)]
        for kind in kinds {
            for lower in [true, false] {
                let x = try Self.sign(k.a, k.g1, kind)
                let y = try Self.ground(k.c, k.g1, .rotateSenderKey(newDistributionId: UUID()), below: x, lower: lower)
                var first = k.g1
                #expect(Self.apply(&first, x).out == .applied(epoch: 2))
                #expect(Self.apply(&first, y).out == .rejectedLostFork(epoch: 2))
                var second = k.g1
                #expect(Self.apply(&second, y).out == .applied(epoch: 2))
                let r = Self.apply(&second, x)
                #expect(r.out == .applied(epoch: 2))
                #expect(r.sx.reorgEpoch == 2)
                #expect(first.lastOpDigest == second.lastOpDigest)
                // The chain bookkeeping of the loser's key stays local; the protocol fields are the same.
                #expect(first.members.map { [$0.peerId, Data([$0.role == .admin ? 1 : 0, $0.status == .removed ? 1 : 0])] } == second.members.map { [$0.peerId, Data([$0.role == .admin ? 1 : 0, $0.status == .removed ? 1 : 0])] })
                #expect(first.displayName == second.displayName)
                #expect(try first.lastOpDigest == x.digest())
            }
        }
    }

    /// F4: the older admin of two non-founders wins.
    @Test("F4: of two admins the one who has been in the group longer wins")
    func f4SeniorAdminWins() throws {
        let k = try Cast()
        for lower in [true, false] {
            let x = try Self.sign(k.b, k.g2, .rename(newName: "b"))
            let y = try Self.ground(k.d, k.g2, .rename(newName: "d"), below: x, lower: lower)
            for order in [[x, y], [y, x]] {
                var g = k.g2
                for op in order { _ = Self.apply(&g, op) }
                #expect(try g.displayName == "b" && g.lastOpDigest == x.digest() && g.currentEpoch == 4)
            }
        }
    }

    @Test("F5: the founder wins against an admin he promoted")
    func f5FounderWins() throws {
        let k = try Cast()
        for lower in [true, false] {
            let x = try Self.sign(k.a, k.g1, .rename(newName: "a"))
            let y = try Self.ground(k.b, k.g1, .rename(newName: "b"), below: x, lower: lower)
            for order in [[x, y], [y, x]] {
                var g = k.g1
                for op in order { _ = Self.apply(&g, op) }
                #expect(try g.displayName == "a" && g.lastOpDigest == x.digest())
            }
        }
    }

    /// F6 and F19: a junior admin cannot remove or demote a senior one, not even when nothing else happens.
    @Test("F6 and F19: removing or demoting a senior admin is refused")
    func f6f19JuniorCannotRemoveSenior() throws {
        let k = try Cast()
        for (g, junior, senior) in [(k.g1, k.b, k.a), (k.g2, k.d, k.b)] {
            for kind in [GroupOpKind.removeMember(peerId: senior.id), .demoteAdmin(peerId: senior.id)] {
                var h = g
                let op = try Self.sign(junior, h, kind)
                #expect(Self.apply(&h, op).out == .rejectedAuthorization)
                #expect(h.currentEpoch == g.currentEpoch && h.lastOpDigest == g.lastOpDigest && h.members == g.members)
            }
        }
    }

    /// F7: only a senior admin promotes, and only members who joined after him.
    @Test("F7: an admin promotes only members who joined after him")
    func f7Promotion() throws {
        let k = try Cast()
        var d = k.g2
        let byD = try Self.sign(k.d, d, .promoteAdmin(peerId: k.c.id))
        #expect(Self.apply(&d, byD).out == .rejectedAuthorization)
        #expect(d.role(of: k.c.id) == .member)
        var a = k.g2
        let byA = try Self.sign(k.a, a, .promoteAdmin(peerId: k.c.id))
        #expect(Self.apply(&a, byA).out == .applied(epoch: 4))
        #expect(a.role(of: k.c.id) == .admin)
        var e = k.g2
        let junior = try Self.sign(k.d, e, .promoteAdmin(peerId: k.x.id))
        #expect(Self.apply(&e, junior).out == .applied(epoch: 4))
    }

    /// F8: the three-way removal circle has one outcome in all six orders.
    @Test("F8: a circle of removals ends the same in every order")
    func f8RemovalCircle() throws {
        let k = try Cast()
        let x = try Self.sign(k.a, k.g2, .removeMember(peerId: k.b.id))
        let y = try Self.sign(k.b, k.g2, .removeMember(peerId: k.d.id))
        let z = try Self.sign(k.d, k.g2, .removeMember(peerId: k.a.id))
        let orders = [[x, y, z], [x, z, y], [y, x, z], [y, z, x], [z, x, y], [z, y, x]]
        for order in orders {
            var g = k.g2
            for op in order {
                let r = Self.apply(&g, op)
                if op == z { #expect(r.out == .rejectedAuthorization) }
            }
            #expect(try g.currentEpoch == 4 && g.lastOpDigest == x.digest())
            #expect(g.role(of: k.a.id) == .admin && g.role(of: k.d.id) == .admin && Self.isRemoved(g, k.b))
        }
    }

    @Test("F9: three renames of three admins end on the founder's")
    func f9ThreeRenames() throws {
        let k = try Cast()
        let x = try Self.sign(k.a, k.g2, .rename(newName: "a"))
        let y = try Self.sign(k.b, k.g2, .rename(newName: "b"))
        let z = try Self.sign(k.d, k.g2, .rename(newName: "d"))
        for order in [[x, y, z], [x, z, y], [y, x, z], [y, z, x], [z, x, y], [z, y, x]] {
            var g = k.g2
            for op in order { _ = Self.apply(&g, op) }
            #expect(try g.displayName == "a" && g.lastOpDigest == x.digest() && g.currentEpoch == 4)
        }
    }

    /// F10: the state to go back to is held for eight ops.
    @Test("F10: the senior op takes back eight ops, but not nine")
    func f10UndoDepth() throws {
        let k = try Cast()
        for (count, expectWin) in [(8, true), (9, false)] {
            var g = k.g1
            for i in 0..<count {
                #expect(Self.apply(&g, try Self.sign(k.b, g, .rename(newName: "b\(i)"))).out == .applied(epoch: UInt64(2 + i)))
            }
            let y = try Self.sign(k.a, k.g1, .rename(newName: "a"))
            let r = Self.apply(&g, y)
            if expectWin {
                #expect(r.out == .applied(epoch: 2))
                #expect(r.sx.reorgEpoch == 2 && r.sx.undoneOps.count == 8)
                #expect(g.displayName == "a")
            } else {
                #expect(r.out == .rejectedEquivocation(epoch: 2))
                #expect(r.sx.equivocationEpoch == 2)
                #expect(g.currentEpoch == 10)
            }
        }
    }

    /// F11: an admin who is removed at the epoch before cannot contest the next one, and fills no list.
    @Test("F11: an op of an admin removed one epoch earlier is refused and not remembered")
    func f11RemovedBeforeTheEpoch() throws {
        let k = try Cast()
        var base = k.g1
        let removal = try Self.sign(k.a, base, .removeMember(peerId: k.b.id))
        #expect(Self.apply(&base, removal).out == .applied(epoch: 2))
        let c = try Self.sign(k.a, base, .rename(newName: "c"))
        let lowerThanC = try Self.ground(k.b, base, .rename(newName: "b"), below: c, lower: true)
        for order in [[c, lowerThanC], [lowerThanC, c]] {
            var g = base
            let lostBefore = g.undo.lost.count
            for op in order {
                let r = Self.apply(&g, op)
                if op == lowerThanC { #expect(r.out == .rejectedAuthorization) }
            }
            #expect(try g.displayName == "c" && g.currentEpoch == 3 && g.lastOpDigest == c.digest())
            #expect(g.undo.lost.count == lostBefore)
        }
    }

    @Test("F12 and F14: a removal beats a rename of the same operator whatever the digests say")
    func f12f14ClassBeforeDigest() throws {
        let k = try Cast()
        for lower in [true, false] {
            let rename = try Self.sign(k.a, k.g1, .rename(newName: "x"))
            let removal = try Self.ground(k.a, k.g1, .removeMember(peerId: k.c.id), below: rename, lower: lower)
            for order in [[rename, removal], [removal, rename]] {
                var g = k.g1
                for op in order { _ = Self.apply(&g, op) }
                #expect(try Self.isRemoved(g, k.c) && g.displayName == "team" && g.lastOpDigest == removal.digest())
            }
        }
    }

    @Test("F13: of two key rotations the admin's wins over the member's")
    func f13RotationTiers() throws {
        let k = try Cast()
        for lower in [true, false] {
            let x = try Self.sign(k.b, k.g1, .rotateSenderKey(newDistributionId: UUID()))
            let y = try Self.ground(k.c, k.g1, .rotateSenderKey(newDistributionId: UUID()), below: x, lower: lower)
            for order in [[x, y], [y, x]] {
                var g = k.g1
                for op in order { _ = Self.apply(&g, op) }
                #expect(try g.lastOpDigest == x.digest())
            }
        }
    }

    @Test("F15: the senior admin's removal beats a rename of the removed admin")
    func f15SeniorRemoval() throws {
        let k = try Cast()
        for lower in [true, false] {
            let x = try Self.sign(k.d, k.g2, .rename(newName: "d"))
            let y = try Self.ground(k.a, k.g2, .removeMember(peerId: k.d.id), below: x, lower: lower)
            for order in [[x, y], [y, x]] {
                var g = k.g2
                for op in order { _ = Self.apply(&g, op) }
                #expect(try g.currentEpoch == 4 && Self.isRemoved(g, k.d) && g.displayName == "team" && g.lastOpDigest == y.digest())
            }
        }
    }

    /// F16: the race of an admin who was removed: he can only win at an older epoch, and the removal is signed again.
    @Test("F16: a rollback at an older epoch is answered by signing the removal again")
    func f16RollbackRace() throws {
        let k = try Cast()
        var atN = k.g2
        let d4 = try Self.sign(k.d, k.g2, .rename(newName: "d"))
        var holder = k.g2
        #expect(Self.apply(&holder, d4).out == .applied(epoch: 4))
        let a5 = try Self.sign(k.a, holder, .removeMember(peerId: k.b.id))
        #expect(Self.apply(&holder, a5).out == .applied(epoch: 5))
        let n = try Self.sign(k.b, k.g2, .rename(newName: "b"))
        #expect(Self.apply(&atN, n).out == .applied(epoch: 4))
        let r = try Self.sign(k.a, atN, .removeMember(peerId: k.b.id))
        // (D4, A5, N, R): N takes back D4 and A5, R then applies on N.
        var one = holder
        let rn = Self.apply(&one, n)
        #expect(rn.out == .applied(epoch: 4) && rn.sx.reorgEpoch == 4)
        // The state of the member who saw N and not R: B is still an admin there (the rest the design names).
        #expect(one.role(of: k.b.id) == .admin && one.currentEpoch == 4 && one.displayName == "b")
        #expect(Self.apply(&one, r).out == .applied(epoch: 5))
        // (D4, N, A5, R): A5 is built on the lost D4.
        var two = k.g2
        #expect(Self.apply(&two, d4).out == .applied(epoch: 4))
        #expect(Self.apply(&two, n).out == .applied(epoch: 4))
        #expect(Self.apply(&two, a5).out == .rejectedLostFork(epoch: 5))
        #expect(Self.apply(&two, r).out == .applied(epoch: 5))
        for g in [one, two] {
            #expect(try g.currentEpoch == 5 && g.lastOpDigest == r.digest() && g.displayName == "b" && Self.isRemoved(g, k.b))
        }
    }

    @Test("F17: leaving stays allowed")
    func f17Leaving() throws {
        let k = try Cast()
        for kind in [GroupOpKind.removeMember(peerId: k.d.id), .demoteAdmin(peerId: k.d.id)] {
            var g = k.g2
            #expect(Self.apply(&g, try Self.sign(k.d, g, kind)).out == .applied(epoch: 4))
        }
    }

    @Test("F18: a member's admin op is refused outright and does not fill the lost list")
    func f18MemberAdminOp() throws {
        let k = try Cast()
        let a = try Self.sign(k.a, k.g2, .rename(newName: "a"))
        let z = try Self.ground(k.c, k.g2, .rename(newName: "z"), below: a, lower: true)
        for order in [[a, z], [z, a]] {
            var g = k.g2
            let lostBefore = g.undo.lost.count
            for op in order {
                let r = Self.apply(&g, op)
                if op == z { #expect(r.out == .rejectedAuthorization) }
            }
            #expect(g.undo.lost.count == lostBefore)
            #expect(try g.displayName == "a" && g.lastOpDigest == a.digest())
        }
    }

    /// The hierarchy holds through a snapshot of the old attack: the removed admin signs the removal of his remover on
    /// the parent of his own removal, with a digest below the removal's, many times over.
    @Test("a removed admin who grinds the digest of a counter removal never wins")
    func grindingRemovedAdminNeverWins() throws {
        let k = try Cast()
        let removal = try Self.sign(k.a, k.g1, .removeMember(peerId: k.b.id))
        var g = k.g1
        #expect(Self.apply(&g, removal).out == .applied(epoch: 2))
        for _ in 0..<12 {
            let counter = try Self.ground(k.b, k.g1, .removeMember(peerId: k.a.id), below: removal, lower: true)
            let r = Self.apply(&g, counter)
            #expect(r.out == .rejectedAuthorization)
            #expect(r.sx.reorgEpoch == nil)
        }
        #expect(Self.isRemoved(g, k.b) && g.role(of: k.a.id) == .admin)
    }

    /// The local actions run the same check before they sign. The store cannot be driven without a relay, so the wiring
    /// is checked in the source: every admin action that targets a member goes through `guardGroupHierarchy`.
    @Test("removing, promoting and demoting go through the hierarchy guard")
    func localActionsAreGuarded() throws {
        let file = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("pizzini/ChatStoreGroups.swift")
        let source = try String(contentsOf: file, encoding: .utf8)
        func body(of name: String) throws -> String {
            let start = try #require(source.range(of: "func \(name)("))
            return String(source[start.upperBound...].prefix(2500))
        }
        let removal = try body(of: "removeFromGroup")
        #expect(removal.contains("guardGroupHierarchy"))
        #expect(try body(of: "signAndBroadcastRoleOp").contains("guardGroupHierarchy"))
        // Both role actions reach the guard through `signAndBroadcastRoleOp`.
        #expect(try body(of: "promoteToAdmin").contains("signAndBroadcastRoleOp"))
        #expect(try body(of: "demoteFromAdmin").contains("signAndBroadcastRoleOp"))
    }
}
