import Foundation
import PizziniCryptoCore

/// Why a received snapshot of a group we already hold is not taken, in check
/// order (PROTOCOL 13.5). The names are the vocabulary of the golden vectors.
enum ResyncDrop: String, Error, Sendable, Equatable {
    case malformedBody = "MalformedBody"
    case malformedBootstrap = "MalformedBootstrap"
    case groupIdMismatch = "GroupIdMismatch"
    case senderNotOperator = "SenderNotOperator"
    case operatorNotContact = "OperatorNotContact"
    case badSignature = "BadSignature"
    case rootMismatch = "RootMismatch"
    /// The snapshot does not list its operator as an active admin.
    case operatorNotActiveAdmin = "OperatorNotActiveAdmin"
    case localNotListed = "LocalNotListed"
    /// A duplicate peer or epoch `UInt64.max`.
    case structural = "Structural"
    /// The operator is not an active admin in the state WE hold: a removed or
    /// never admin cannot overwrite us.
    case operatorNotAdminHere = "OperatorNotAdminHere"
    /// Not ahead of what we hold: a lower epoch, or the same epoch with the same
    /// or a higher last digest.
    case notNewer = "NotNewer"
}

/// The admin resync (PROTOCOL 13.5): a signed bootstrap snapshot sent to members
/// who already hold the group. It is the heal path for a group whose operation
/// chain forked (13.3) and the way a member that missed operations catches up. The
/// wire is the bootstrap of a newcomer, unchanged.
extension ChatGroup {
    /// Does the snapshot outrank the state we hold? A higher epoch wins; at the
    /// same epoch the lower last digest wins (every member picks the same one of
    /// two forks).
    func snapshotOutranks(_ b: GroupBootstrap) -> Bool {
        b.currentEpoch > currentEpoch
            || (b.currentEpoch == currentEpoch && byteLexLess(b.lastOpDigest, lastOpDigest))
    }

    /// The verdict on a kind `0x09` for a group we hold (`payload` is
    /// `group_id || bootstrap bytes`). On success the group has taken the
    /// snapshot's members, name, epoch and digest, and the returned side effects
    /// say what the host does next (the same as after an applied op).
    ///
    /// Kept from our own state: the invitation flag, our own chain and everything
    /// about the chains of members that stay (a member listed again with another
    /// join epoch, or removed, loses its chains), the queue of future ops
    /// (replayed). Dropped: the digest window and the undo points.
    mutating func evaluateIncomingResync(
        payload: Data,
        sender: Data,
        local: Data,
        localDevice: UInt8 = 1,
        operatorIsContact: (Data) -> Bool,
    ) -> Result<ApplySideEffects, ResyncDrop> {
        guard let (envelopeGroupId, bootstrapBytes) = GroupEnvelope.decodeBootstrap(payload) else {
            return .failure(.malformedBody)
        }
        guard let b = GroupBootstrap.decode(bootstrapBytes) else { return .failure(.malformedBootstrap) }
        guard envelopeGroupId == b.groupId, b.groupId == id else { return .failure(.groupIdMismatch) }
        // A snapshot of the other version than the group's is never taken (no upgrade, no downgrade).
        guard (b.version == GroupBootstrap.bootstrapVersionPQ) == pq else { return .failure(.structural) }
        guard sender == b.operatorIdentity else { return .failure(.senderNotOperator) }
        guard operatorIsContact(b.operatorIdentity) else { return .failure(.operatorNotContact) }
        guard (try? b.verifySignature()) == true else { return .failure(.badSignature) }
        guard b.verifyMemberSetRoot() else { return .failure(.rootMismatch) }
        guard b.members.contains(where: { $0.peerId == b.operatorIdentity && $0.role == .admin && $0.status != .removed }) else {
            return .failure(.operatorNotActiveAdmin)
        }
        guard b.members.contains(where: { $0.peerId == local }) else { return .failure(.localNotListed) }
        guard Set(b.members.map(\.peerId)).count == b.members.count, b.currentEpoch < UInt64.max else {
            return .failure(.structural)
        }
        guard members.contains(where: { $0.peerId == b.operatorIdentity && $0.role == .admin && $0.status != .removed }) else {
            return .failure(.operatorNotAdminHere)
        }
        guard snapshotOutranks(b) else { return .failure(.notNewer) }
        return .success(adoptSnapshot(b, local: local, localDevice: localDevice))
    }

    /// Take the members, name, epoch and digest of a verified snapshot.
    private mutating func adoptSnapshot(_ b: GroupBootstrap, local: Data, localDevice: UInt8) -> ApplySideEffects {
        var sx = ApplySideEffects(localIdentityPub: local, localDevice: localDevice)
        let beforeActive = Set(activeMembers.map(\.peerId))
        let beforeRoles = Dictionary(members.map { ($0.peerId, $0.role) }, uniquingKeysWith: { a, _ in a })
        let localWasRemoved = members.contains { $0.peerId == local && $0.status == .removed }

        var newMembers = b.members
        for i in newMembers.indices {
            let m = newMembers[i]
            let sameRow = members.first(where: { $0.peerId == m.peerId })
                .map { $0.joinedAtEpoch == m.joinedAtEpoch && $0.status != .removed } ?? false
            if m.status == .removed || !sameRow {
                // Removed, or a member we did not hold this way: whatever chain we
                // recorded is not his current one.
                forgetChains(of: m.peerId)
                mySkdmRecipients.remove(m.peerId)
            }
            if m.status == .pendingSKDM, currentDistId(of: m.peerId, device: 1) != nil {
                newMembers[i].status = .active
            }
        }
        let listed = Set(newMembers.map(\.peerId))
        for gone in members.map(\.peerId) where !listed.contains(gone) {
            forgetChains(of: gone)
            mySkdmRecipients.remove(gone)
        }
        displayName = b.displayName
        members = newMembers
        currentEpoch = b.currentEpoch
        lastOpDigest = b.lastOpDigest
        recentOpDigests = [String(b.currentEpoch): b.lastOpDigest]
        undo.clear()

        let afterActive = Set(activeMembers.map(\.peerId))
        let localActive = afterActive.contains(local)
        sx.newActiveMembers = afterActive.subtracting(beforeActive).subtracting([local])
        sx.requestSelfChainClear = !localWasRemoved && !localActive
        sx.requestSelfRotation = localActive && beforeActive.contains { $0 != local && !afterActive.contains($0) }
        sx.rolesChanged = members.contains { beforeRoles[$0.peerId] != $0.role }
        replayPending(sideEffects: &sx)
        return sx
    }
}
