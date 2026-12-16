import Foundation

/// Seniority of an active group member: smaller is older. Compared field by field, the epoch numerically, the peer id
/// byte by byte. Nobody picks it for himself: `joinedAtEpoch` is the epoch of the op that added the member and is part
/// of the member set root, so every member holds the same value.
struct MemberSeniority: Sendable, Equatable {
    let joinedAtEpoch: UInt64
    /// 0 for the creator of the group (the only row whose `addedBy` is the member itself), 1 for everybody else.
    let flag: UInt8
    let peer: Data

    func isLess(than other: MemberSeniority) -> Bool {
        if joinedAtEpoch != other.joinedAtEpoch { return joinedAtEpoch < other.joinedAtEpoch }
        if flag != other.flag { return flag < other.flag }
        return byteLexLess(peer, other.peer)
    }
}

/// Seniority of `peer` in `rows`, nil if the peer is not an active member there.
func memberSeniority(rows: [GroupMember], of peer: Data) -> MemberSeniority? {
    guard let row = rows.first(where: { $0.peerId == peer && $0.status != .removed }) else { return nil }
    return MemberSeniority(joinedAtEpoch: row.joinedAtEpoch, flag: row.addedBy == peer ? 0 : 1, peer: peer)
}

func isAdmin(rows: [GroupMember], peer: Data) -> Bool {
    rows.contains { $0.peerId == peer && $0.role == .admin && $0.status != .removed }
}

/// Whether `operatorIdentity` may sign `kind` against the member list `rows`. Besides the role this enforces the
/// hierarchy: only a more senior admin removes or demotes an admin (so nobody can undo his own removal by signing
/// the removal of his remover at the same epoch), and an admin only promotes members who joined after him (so a
/// promotion cannot place someone above the admins in between). Leaving (removing or demoting oneself) stays allowed.
func authorisedIn(rows: [GroupMember], operatorIdentity opId: Data, kind: GroupOpKind) -> Bool {
    switch kind {
    case .create:
        // Create is not applied through the state machine; see `ChatGroup.create(fromCreate:...)`.
        return false
    case .rotateSenderKey:
        return memberSeniority(rows: rows, of: opId) != nil
    case .addMember, .rename:
        return isAdmin(rows: rows, peer: opId)
    case let .removeMember(target), let .demoteAdmin(target):
        guard isAdmin(rows: rows, peer: opId) else { return false }
        if target == opId || !isAdmin(rows: rows, peer: target) { return true }
        return seniorTo(rows: rows, opId, target)
    case let .promoteAdmin(target):
        guard isAdmin(rows: rows, peer: opId) else { return false }
        // An existing admin or a non-member is refused by the mutation itself with its own reason.
        if target == opId || isAdmin(rows: rows, peer: target) { return true }
        guard memberSeniority(rows: rows, of: target) != nil else { return true }
        return seniorTo(rows: rows, opId, target)
    }
}

private func seniorTo(rows: [GroupMember], _ a: Data, _ b: Data) -> Bool {
    guard let sa = memberSeniority(rows: rows, of: a), let sb = memberSeniority(rows: rows, of: b) else { return false }
    return sa.isLess(than: sb)
}
