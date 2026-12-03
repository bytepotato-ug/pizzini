import Foundation
import PizziniCryptoCore

/// A group operation this device asked device 1 to sign and has not seen arrive yet
/// (PROTOCOL 13.9). Memory only.
struct PendingGroupRequest: Sendable, Equatable {
    let groupId: Data
    let requestId: Data
    let kind: GroupOpKind
    let createdAt: Date
}

/// What became of one housekeeping frame for device 1 of a contact.
enum HousekeepingResult: Sendable, Equatable {
    case sent
    /// Kept in the backlog; sent when the channel is ready (PROTOCOL 13.7).
    case queued
    case dropped
}

/// Pure rules of the requests a device other than 1 makes (shared with the Rust
/// client core through the golden vectors and tests).
nonisolated enum GroupRequestRules {
    /// A request waits this long for device 1 (the life of its copy in the backlog).
    static let lifetime: TimeInterval = 7 * 86_400
    static let servedKept = 256

    /// Is what a request asked for true in the group now? A Create when the group exists.
    static func satisfied(group g: ChatGroup?, kind: GroupOpKind) -> Bool {
        guard let g else { return false }
        func member(_ p: Data) -> GroupMember? { g.members.first { $0.peerId == p } }
        switch kind {
        case .create: return true
        case let .addMember(peer, _, _): return member(peer).map { $0.status != .removed } ?? false
        case let .removeMember(peer): return member(peer)?.status == .removed
        case let .promoteAdmin(peer): return member(peer)?.role == .admin
        case let .demoteAdmin(peer): return member(peer)?.role == .member
        case let .rename(name): return g.displayName == name
        case .rotateSenderKey: return true
        }
    }
}

extension ChatStore {
    // MARK: - Only device 1 signs (PROTOCOL 13.9)

    /// A device other than 1 does not sign a group operation: the same guards as for a
    /// tap have run, then device 1 is asked over the sibling channel (`accountSync`
    /// 0x09, 7 days in the backlog). The change shows once device 1's operation arrives.
    @MainActor
    @discardableResult
    func forwardGroupOp(groupId: Data, kind: GroupOpKind) -> Bool {
        guard let own = myIdentityPublicCached, (try? kind.encodedPayload()) != nil else { return false }
        var requestBytes = [UInt8](repeating: 0, count: 16)
        _ = SecRandomCopyBytes(kSecRandomDefault, 16, &requestBytes)
        let requestId = Data(requestBytes)
        let now = Date()
        let sync = AccountSync(
            stampMillis: UInt64(max(0, now.timeIntervalSince1970 * 1000)),
            change: .groupOpRequest(groupId: groupId, requestId: requestId, kind: kind),
        )
        var plain = Data([RelayClient.InnerEnvelopeKind.accountSync.rawValue])
        plain.append(sync.encode())
        pendingGroupRequests.append(PendingGroupRequest(groupId: groupId, requestId: requestId, kind: kind, createdAt: now))
        if let gIdx = groupIndex(forId: groupId) {
            appendGroupSystem(
                groupAt: gIdx,
                String(localized: "Waiting for your main device to carry this out.", comment: "System line shown inside a group conversation after an action was handed to the main device of the account, which signs all group actions. The action appears once the main device has done it"),
            )
            Storage.upsertGroup(state.groups[gIdx])
        }
        sendToDevice(identity: own, device: 1, plaintext: plain, messageId: Self.makeMessageId(), ttl: 7 * 86_400, allowBacklog: true)
        return true
    }

    /// Device 1 serves a request of another device of our account: the same function
    /// the user's tap calls, with its own guards (admin, contact, member rules). A
    /// request is done once (a copy from the backlog is ignored). A device other than 1
    /// ignores it.
    @MainActor
    func serveGroupOpRequest(groupId: Data, requestId: Data, kind: GroupOpKind) {
        guard myDeviceID == 1, let myCard else { return }
        if servedGroupRequestIds.contains(requestId) { return }
        servedGroupRequestIds.append(requestId)
        if servedGroupRequestIds.count > GroupRequestRules.servedKept {
            servedGroupRequestIds.removeFirst(servedGroupRequestIds.count - GroupRequestRules.servedKept)
        }
        func contact(_ identity: Data) -> Contact? { state.contacts.first { $0.identityPub == identity } }
        let done: Bool
        switch kind {
        case let .create(name, initialMembers):
            guard groupIndex(forId: groupId) == nil else { return }
            let invitees = initialMembers.filter { $0.peerId != myCard.peerId }.compactMap { contact($0.peerId) }
            guard invitees.count == initialMembers.filter({ $0.peerId != myCard.peerId }).count else {
                diagLog("group", "group operation request refused: an invitee is not a contact")
                return
            }
            done = createGroup(name: name, initialContacts: invitees, groupId: groupId) != nil
        case let .addMember(peer, _, _):
            guard let c = contact(peer) else { diagLog("group", "group operation request refused: not a contact"); return }
            done = inviteToGroup(groupId: groupId, contact: c)
        case let .removeMember(peer):
            done = removeFromGroup(groupId: groupId, peerIdentity: peer)
        case let .promoteAdmin(peer):
            done = promoteToAdmin(groupId: groupId, peerIdentity: peer)
        case let .demoteAdmin(peer):
            done = demoteFromAdmin(groupId: groupId, peerIdentity: peer)
        case let .rename(newName):
            done = renameGroup(groupId: groupId, newName: newName)
        case .rotateSenderKey:
            done = false
        }
        if !done { diagLog("group", "group operation request refused") }
    }

    /// Requests whose effect is in the group now are done; requests older than a week
    /// are dropped.
    @MainActor
    func settleGroupRequests() {
        guard !pendingGroupRequests.isEmpty else { return }
        let now = Date()
        pendingGroupRequests.removeAll { r in
            if GroupRequestRules.satisfied(group: groupIndex(forId: r.groupId).map { state.groups[$0] }, kind: r.kind) { return true }
            return now.timeIntervalSince(r.createdAt) >= GroupRequestRules.lifetime
        }
    }

    /// The ops of ours that a contested epoch took back (13.3) are signed again on top
    /// of the winner, where they still make sense (the same guards as a tap). Device 1
    /// only: it is the one device that signs. A rotation is not repeated: its new chain
    /// id reached the members with the sender key.
    @MainActor
    func reissueUndone(groupId: Data, undone: [Data]) {
        guard myDeviceID == 1, let myCard else { return }
        for bytes in undone {
            guard let op = GroupOp.decode(bytes), op.operatorIdentity == myCard.peerId else { continue }
            let done: Bool
            switch op.kind {
            case let .addMember(peer, _, _):
                guard let c = state.contacts.first(where: { $0.identityPub == peer }) else { continue }
                done = inviteToGroup(groupId: groupId, contact: c)
            case let .removeMember(peer): done = removeFromGroup(groupId: groupId, peerIdentity: peer)
            case let .promoteAdmin(peer): done = promoteToAdmin(groupId: groupId, peerIdentity: peer)
            case let .demoteAdmin(peer): done = demoteFromAdmin(groupId: groupId, peerIdentity: peer)
            case let .rename(newName): done = renameGroup(groupId: groupId, newName: newName)
            default: continue
            }
            diagLog("group", "op taken back at a contested epoch, signed again: \(done ? "yes" : "no")")
        }
    }

    // MARK: - Resync (PROTOCOL 13.5)

    /// The admin resync: our snapshot of the group, signed, to every active member. A
    /// member that holds the group takes it when it outranks its own state (a higher
    /// epoch, or the lower digest at the same epoch) and we are an admin there; a member
    /// that does not hold the group gets the invitation again. Device 1 only.
    @MainActor
    @discardableResult
    func resyncGroup(groupId: Data) -> Bool {
        guard myDeviceID == 1, let session, let myCard, let gIdx = groupIndex(forId: groupId) else { return false }
        let g = state.groups[gIdx]
        guard !g.pendingInvitation, g.role(of: myCard.peerId) == .admin,
              g.activeMembers.contains(where: { $0.peerId == myCard.peerId }),
              let snapshot = signBootstrap(session: session, group: g, operatorIdentity: myCard.peerId)
        else { return false }
        for m in g.activeMembers where m.peerId != myCard.peerId {
            broadcastGroupBootstrap(bootstrap: snapshot, toPeer: m.peerId, session: session)
        }
        return true
    }

    /// A snapshot of a group we hold: taken only from an admin we know, and only when it
    /// outranks our state; what an applied op would do afterwards (warnings, rotation,
    /// clearing our chain) is done the same way.
    @MainActor
    func handleGroupResync(payload: Data, fromPeer sender: Data, groupAt gIdx: Int) {
        guard let session, let myCard else { return }
        let contacts = Set(state.contacts.map(\.identityPub))
        let verdict = state.groups[gIdx].evaluateIncomingResync(
            payload: payload, sender: sender, local: myCard.peerId, localDevice: myDeviceID,
            operatorIsContact: { contacts.contains($0) },
        )
        switch verdict {
        case let .failure(why):
            pzLog("[pizzini.group] resync ← \(short(sender)): dropped (\(why.rawValue))")
        case let .success(sx):
            applyPostMutationSideEffects(groupAt: gIdx, sideEffects: sx, session: session)
            appendGroupSystem(
                groupAt: gIdx,
                String(localized: "An admin resynchronised this group.", comment: "System line shown inside a group conversation after an admin sent a fresh copy of the group state to bring all members back in line"),
            )
            Storage.upsertGroup(state.groups[gIdx])
            settleGroupRequests()
        }
    }

    // MARK: - Housekeeping that must not get lost (PROTOCOL 13.7)

    /// Housekeeping (operation, sender key, bootstrap) to device 1 of a contact: now when
    /// the channel is ready, else from the device backlog (7 days), so a group made right
    /// after pairing, or while the invitee is offline or no relay took the frame, still
    /// delivers. The order of the frames to one contact is kept: while older ones wait,
    /// a new one waits behind them.
    @MainActor
    func sendHousekeepingQueued(toPeer peer: Data, inner: Data, messageId id: Data) -> HousekeepingResult {
        guard let cIdx = contactIndex(forIdentity: peer), !isIdentityBlocked(peer) else {
            diagLog("group", "housekeeping to an unknown contact dropped")
            return .dropped
        }
        let ttl = state.contacts[cIdx].ttlSeconds
        if deviceChannelReady(peer, 1), !Storage.backlog(peer: peer, device: 1).isEmpty {
            flushDeviceBacklog(identity: peer, device: 1)
        }
        if !deviceChannelReady(peer, 1) || !Storage.backlog(peer: peer, device: 1).isEmpty {
            Storage.appendBacklog(peer: peer, device: 1, messageId: id, inner: inner, ttl: ttl)
            return .queued
        }
        if sendToDevice(identity: peer, device: 1, plaintext: inner, messageId: id, ttl: ttl, allowBacklog: true) {
            return .sent
        }
        return Storage.backlog(peer: peer, device: 1).contains { $0.messageId == id } ? .queued : .dropped
    }

    /// Housekeeping to every device of a contact: device 1 as above, the others as
    /// companions with the same inner message (now when the channel is ready, else from
    /// the backlog).
    @MainActor
    @discardableResult
    func sendHousekeepingAll(toPeer peer: Data, inner: Data) -> HousekeepingResult {
        let id = Self.makeGroupMessageId()
        let result = sendHousekeepingQueued(toPeer: peer, inner: inner, messageId: id)
        if let cIdx = contactIndex(forIdentity: peer), !isIdentityBlocked(peer) {
            sendHousekeepingCompanions(forContactAt: cIdx, messageId: id, inner: inner, ttl: state.contacts[cIdx].ttlSeconds)
        }
        return result
    }
}
