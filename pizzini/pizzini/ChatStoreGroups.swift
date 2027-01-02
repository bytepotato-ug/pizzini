import Foundation
import PizziniCryptoCore
import UniformTypeIdentifiers

/// Group-chat surface on `ChatStore`. Lives in its own file to keep
/// ChatStore.swift's 1.5K-line core legible while still piggybacking
/// on its `state`, `session`, `relay`, and outbox plumbing.
///
/// Trust gates (audit fixes):
///
/// * `handleGroupOp` for `Create` requires the sender to BE the
///   operator (no forwarding) AND the operator to be in our 1:1
///   contacts. Same gate applied to `handleGroupBootstrap`.
///   (CRITICAL-1.)
/// * `handleGroupChat` decrypts only when the sender is an active
///   member of the named group. (CRITICAL-2.)
/// * `handleGroupKeyDistribution` installs a peer's chain only when
///   the group exists locally AND the peer is an active member of it.
///   (CRITICAL-3.)
///
/// Bidirectional SKDM exchange (HIGH-2): every time the group's
/// member set or our chain changes, the host calls
/// `ensureMySKDMReachesActiveMembers` to ship our current SKDM to any
/// active member who hasn't yet received it. The set of recipients
/// we've already shipped to lives on `ChatGroup.mySkdmRecipients` and
/// resets on rotation.
///
/// Mandatory rotation on remove (HIGH-1): every remaining active
/// member rotates their own chain when a `RemoveMember` op lands —
/// not just the admin who issued it. The state machine sets a
/// `requestSelfRotation` flag in `ApplySideEffects`; the host fires
/// one `rotateMyGroupChain` per call (coalesced regardless of how
/// many removes arrived in the same drain).
///
/// Wiring summary:
///
/// **Outbound** (this file):
///   - `createGroup`     — mint groupId, sign Create op, generate
///                         local sender-key, broadcast op + SKDM to
///                         every invitee.
///   - `inviteToGroup`   — admin-only; build AddMember op, ship a
///                         signed `GroupBootstrap` to the newcomer
///                         (so they can build local state without an
///                         op-chain replay), broadcast the AddMember
///                         to all current members, ship our current
///                         SKDM to the newcomer.
///   - `removeFromGroup` — admin-only; build RemoveMember op,
///                         broadcast, mark our local row as removed,
///                         then rotate our own chain so the removed
///                         member can no longer decrypt.
///   - `renameGroup`     — admin-only; signed Rename op.
///   - `promoteAdmin` / `demoteAdmin` — admin-only role flips with
///                         last-admin protection.
///   - `sendGroupMessage` — encrypt once with our chain, fan out N
///                          sealed-sender envelopes (one per active
///                          member except self).
///   - `rotateMyGroupChain` — mint a fresh dist_id, sign a
///                            RotateSenderKey op, broadcast op + new
///                            SKDM to every active member.
///
/// **Inbound** (this file too): handlers for the four group inner-
/// envelope kinds — `handleGroupOp(...)`,
/// `handleGroupKeyDistribution(...)`, `handleGroupChat(...)`,
/// `handleGroupBootstrap(...)`.
extension ChatStore {
    // ─── Outbound: create / invite / remove / rename / roles ────────

    /// Create a new group with `name` and the given `initialContacts`
    /// as additional members. The local user is auto-included as the
    /// admin; `initialContacts` MUST be 1:1-paired contacts (the
    /// design rule: "you can only be added by someone who has already
    /// QR-paired with you in person"). Returns the new `ChatGroup.id`,
    /// or nil if a precondition failed (no session, name empty,
    /// initialContacts not all paired, or the group would exceed
    /// `ChatGroup.maxMembers`).
    @discardableResult
    func createGroup(name: String, initialContacts: [Contact], groupId requestedId: Data? = nil) -> Data? {
        guard let session, let myCard else { return nil }
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty else { return nil }
        // Cap is N = local + invitees.
        guard initialContacts.count + 1 <= ChatGroup.maxMembers else { return nil }
        // Every invitee must be 1:1-paired. The admin can't bootstrap
        // a group with someone they've never verified — that's the
        // load-bearing trust property documented in `Group.swift`.
        let allPaired = initialContacts.allSatisfy { c in
            state.contacts.contains(where: { $0.identityPub == c.identityPub })
        }
        guard allPaired else { return nil }
        // No duplicate invitees.
        let unique = Set(initialContacts.map(\.identityPub))
        guard unique.count == initialContacts.count else { return nil }

        // 16-byte random group id (a request from another device of ours brings its own).
        let groupId: Data
        if let requestedId {
            guard requestedId.count == GroupOp.groupIdSize, groupIndex(forId: requestedId) == nil else { return nil }
            groupId = requestedId
        } else {
            var gidBytes = [UInt8](repeating: 0, count: 16)
            _ = SecRandomCopyBytes(kSecRandomDefault, 16, &gidBytes)
            groupId = Data(gidBytes)
        }

        // Build the Create op header. Operator = self; initial
        // members = [self.admin] + invitees.member.
        // Self's displayName isn't sent on the wire as the user-
        // visible label — `memberDisplayName` overrides at render
        // time. Keep it empty so a recipient who somehow ends up in
        // the bake-fallback path (peerId not in their contacts) sees
        // the fingerprint shorthand rather than the misleading "you"
        // (audit MEDIUM-8).
        var members: [GroupOpInitialMember] = [
            GroupOpInitialMember(
                peerId: myCard.peerId,
                role: .admin,
                displayName: "",
            ),
        ]
        for c in initialContacts {
            members.append(GroupOpInitialMember(
                peerId: c.identityPub,
                role: .member,
                displayName: c.displayName,
            ))
        }
        let kind = GroupOpKind.create(name: trimmedName, initialMembers: members)
        // Only device 1 signs group operations (13.9): another device asks it, with the
        // same checks done above. The group appears when device 1's Create arrives.
        if myDeviceID != 1 {
            return forwardGroupOp(groupId: groupId, kind: kind) ? groupId : nil
        }
        guard !readyRelays.isEmpty else { return nil }
        // Create op has no prior state — witness is the canonical
        // empty-member-set root. Receivers of the Create op
        // bootstrap directly from the op's `initialMembers`
        // without running through `apply`, so this value is
        // structural rather than validated against any local view.
        // Version 3 (post-quantum signatures) when this device can sign it and every invitee can check it; otherwise version 2, for
        // good (docs/PROTOCOL.md 13.10): a mixed group stays on the version every member understands.
        let createVersion = session.pqGroupReady && initialContacts.allSatisfy { session.pqGroupCapable(peer: $0.identityPub) }
            ? GroupOp.opVersionPQ : GroupOp.opVersion
        guard let signedOp = signOp(
            session: session,
            groupId: groupId,
            epoch: 0,
            parent: GroupOp.zeroParentDigest,
            operatorIdentity: myCard.peerId,
            priorMemberSetRoot: ChatGroup.memberSetRoot(of: []),
            kind: kind,
            version: createVersion,
        ) else { return nil }

        // Construct local state from the freshly-signed Create op.
        guard let signedBytes = try? signedOp.encoded() else { return nil }
        guard var group = ChatGroup.create(
            fromCreate: signedOp,
            signedBytes: signedBytes,
            localIdentityPub: myCard.peerId,
        ) else { return nil }
        // Creator implicitly accepted by tapping Create — clear the
        // invitation flag that `ChatGroup.create` defaults to true
        // for the receive-side bootstrap path.
        group.pendingInvitation = false

        // Mint our local sender-key chain. Failures here would mean
        // libsignal-state corruption — surface as nil so the UI can
        // bail out cleanly.
        let myDist = UUID()
        guard let mySKDM = try? session.senderKeyDistributionCreate(distributionId: myDist) else {
            return nil
        }
        group.myCurrentDistributionId = myDist
        group.memberDistributionIds[myCard.peerId] = myDist
        // The creator's own row goes straight to .active (we have our
        // own SKDM right here; no exchange needed for ourselves).
        if let idx = group.members.firstIndex(where: { $0.peerId == myCard.peerId }) {
            group.members[idx].status = .active
        }
        // Persist the libsignal sender-key state to disk.
        persistSession()

        state.groups.append(group)
        let gIdx = state.groups.count - 1
        Storage.upsertGroup(state.groups[gIdx])

        diagLog("group", "createGroup \(short(groupId)) name=\"\(trimmedName)\""
            + " admin=\(short(myCard.peerId)) inviting \(initialContacts.count) member(s):"
            + " " + initialContacts.map { short($0.identityPub) }.joined(separator: ", "))
        // Broadcast: every invitee gets the signed Create op (0x08)
        // AND the creator's SKDM (0x07). Order matters only loosely
        // — both are independent inner envelopes, and the receiver
        // can apply them in either order (apply Create first, then
        // process SKDM; or process SKDM first, then apply Create —
        // libsignal doesn't care).
        //
        // Fan-out timing leak (audit LOW-5): N pairwise sends back-
        // to-back let the relay correlate "one fan-out, group of
        // size N" by burst timing. Tor's circuit-isolation defaults
        // and per-recipient delivery jitter are the v2 mitigation.
        mirrorGroupOpToSiblings(signedBytes)
        for c in initialContacts {
            broadcastGroupOp(signedBytes, toPeer: c.identityPub, session: session)
            broadcastSenderKeyDistribution(
                groupId: groupId,
                skdm: mySKDM,
                toPeer: c.identityPub,
                session: session,
                groupAt: gIdx,
            )
        }
        Storage.upsertGroup(state.groups[gIdx])
        return groupId
    }

    /// Admin-only: add a 1:1-paired contact to an existing group.
    /// Builds an `AddMember` op chained from the group's current
    /// `lastOpDigest`, ships a signed `GroupBootstrap` of the
    /// post-AddMember state to the newcomer (so they can build local
    /// state from a single envelope without replaying our op chain),
    /// broadcasts the op to every active member + the newcomer, and
    /// ships our current SKDM to the newcomer.
    @discardableResult
    func inviteToGroup(groupId: Data, contact: Contact) -> Bool {
        guard let session, let myCard,
              let gIdx = groupIndex(forId: groupId)
        else { return false }
        guard state.groups[gIdx].role(of: myCard.peerId) == .admin else { return false }
        // Must be 1:1-paired.
        guard state.contacts.contains(where: { $0.identityPub == contact.identityPub }) else {
            return false
        }
        // Cap.
        guard state.groups[gIdx].activeMembers.count + 1 <= ChatGroup.maxMembers else { return false }
        // Already in?
        if state.groups[gIdx].members.contains(where: {
            $0.peerId == contact.identityPub && $0.status != .removed
        }) { return false }
        // Someone who cannot read version 3 operations cannot join a group on version 3 (docs/PROTOCOL.md 13.10).
        if state.groups[gIdx].pq, !session.pqGroupCapable(peer: contact.identityPub) {
            diagLog("group", "invite refused: \(short(contact.identityPub)) cannot take part in a group with post-quantum signatures yet")
            return false
        }

        let kind = GroupOpKind.addMember(
            peerId: contact.identityPub,
            role: .member,
            displayName: contact.displayName,
        )
        if myDeviceID != 1 { return forwardGroupOp(groupId: groupId, kind: kind) }
        guard let signedOp = signOp(
            session: session,
            groupId: groupId,
            epoch: state.groups[gIdx].currentEpoch + 1,
            parent: state.groups[gIdx].lastOpDigest,
            operatorIdentity: myCard.peerId,
            priorMemberSetRoot: state.groups[gIdx].memberSetRoot,
            kind: kind,
        ) else { return false }

        // Apply locally first so our own state advances even if a
        // broadcast fails partway through. Capture side effects so
        // the post-apply hook can ship our SKDM to the newcomer (the
        // newcomer is now in `newActiveMembers`).
        var sx = ChatGroup.ApplySideEffects(localIdentityPub: myCard.peerId, localDevice: myDeviceID)
        if case .applied = state.groups[gIdx].apply(signedOp, sideEffects: &sx) {} else {
            return false
        }

        guard let signedBytes = try? signedOp.encoded() else { return false }

        // Ship the GroupBootstrap to the newcomer FIRST so they can
        // construct a local ChatGroup before any AddMember/SKDM
        // arrives. This closes audit HIGH-7 (the AddMember-without-
        // local-group drop path).
        if let bootstrap = signBootstrap(session: session, group: state.groups[gIdx], operatorIdentity: myCard.peerId) {
            broadcastGroupBootstrap(
                bootstrap: bootstrap,
                toPeer: contact.identityPub,
                session: session,
            )
        }

        // Broadcast the AddMember op to every current active member
        // (other than us) AND the newcomer.
        let recipients = state.groups[gIdx].activeMembers
            .map(\.peerId)
            .filter { $0 != myCard.peerId }
        mirrorGroupOpToSiblings(signedBytes)
        for peer in recipients {
            broadcastGroupOp(signedBytes, toPeer: peer, session: session)
        }

        // Reciprocal SKDM exchange (HIGH-2): ship our current SKDM to
        // the newcomer (and any other active member who hasn't yet
        // received it). The hook also covers the case where the
        // newcomer is reached via a state mutation we didn't
        // initiate.
        applyPostMutationSideEffects(groupAt: gIdx, sideEffects: sx, session: session)
        Storage.upsertGroup(state.groups[gIdx])
        return true
    }

    /// Admin-only: remove a member from a group. Local state advances
    /// immediately; remaining members receive the `RemoveMember` op
    /// and apply it; the local user then rotates their sender-key
    /// chain so the removed member can no longer decrypt subsequent
    /// messages from us. Other remaining members rotate independently
    /// when they apply the same op (audit fix HIGH-1).
    @discardableResult
    func removeFromGroup(groupId: Data, peerIdentity: Data) -> Bool {
        guard let session, let myCard,
              let gIdx = groupIndex(forId: groupId)
        else { return false }
        guard state.groups[gIdx].role(of: myCard.peerId) == .admin else { return false }
        guard state.groups[gIdx].members.contains(where: {
            $0.peerId == peerIdentity && $0.status != .removed
        }) else { return false }

        let kind = GroupOpKind.removeMember(peerId: peerIdentity)
        guard guardGroupHierarchy(groupAt: gIdx, operatorIdentity: myCard.peerId, kind: kind) else { return false }
        if myDeviceID != 1 { return forwardGroupOp(groupId: groupId, kind: kind) }
        guard let signedOp = signOp(
            session: session,
            groupId: groupId,
            epoch: state.groups[gIdx].currentEpoch + 1,
            parent: state.groups[gIdx].lastOpDigest,
            operatorIdentity: myCard.peerId,
            priorMemberSetRoot: state.groups[gIdx].memberSetRoot,
            kind: kind,
        ) else { return false }

        var sx = ChatGroup.ApplySideEffects(localIdentityPub: myCard.peerId, localDevice: myDeviceID)
        if case let .rejectedMalformed(reason) = state.groups[gIdx].apply(signedOp, sideEffects: &sx) {
            // Last-admin protection (or any other reject) surfaces
            // here; tell the user instead of silently failing
            // (audit MEDIUM-4).
            appendGroupSystem(groupAt: gIdx, String(localized: "Couldn't remove this member: \(Self.localizedGroupRejection(reason)).", comment: "System line shown inside a group conversation when removing a member failed. The placeholder is the reason, for example that the last admin cannot be removed"))
            Storage.upsertGroup(state.groups[gIdx])
            return false
        }

        guard let signedBytes = try? signedOp.encoded() else { return false }
        mirrorGroupOpToSiblings(signedBytes)
        for member in state.groups[gIdx].activeMembers
            where member.peerId != myCard.peerId {
            broadcastGroupOp(signedBytes, toPeer: member.peerId, session: session)
        }
        // Mandatory rotation post-remove (slice 4d / audit HIGH-1).
        // The state machine flagged `requestSelfRotation` if we are
        // still active; the post-mutation hook fires a single
        // rotation regardless of how many remove ops applied in this
        // call.
        applyPostMutationSideEffects(groupAt: gIdx, sideEffects: sx, session: session)
        Storage.upsertGroup(state.groups[gIdx])
        return true
    }

    /// Admin-only: rename the group. Surfaces inline errors via a
    /// system row when the apply rejects (e.g. authorization).
    @discardableResult
    func renameGroup(groupId: Data, newName: String) -> Bool {
        guard let session, let myCard,
              let gIdx = groupIndex(forId: groupId)
        else { return false }
        let trimmed = newName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return false }
        guard state.groups[gIdx].role(of: myCard.peerId) == .admin else { return false }
        guard state.groups[gIdx].displayName != trimmed else { return false }

        let kind = GroupOpKind.rename(newName: trimmed)
        if myDeviceID != 1 { return forwardGroupOp(groupId: groupId, kind: kind) }
        guard let signedOp = signOp(
            session: session,
            groupId: groupId,
            epoch: state.groups[gIdx].currentEpoch + 1,
            parent: state.groups[gIdx].lastOpDigest,
            operatorIdentity: myCard.peerId,
            priorMemberSetRoot: state.groups[gIdx].memberSetRoot,
            kind: kind,
        ) else { return false }

        var sx = ChatGroup.ApplySideEffects(localIdentityPub: myCard.peerId, localDevice: myDeviceID)
        if case .applied = state.groups[gIdx].apply(signedOp, sideEffects: &sx) {} else {
            return false
        }
        guard let signedBytes = try? signedOp.encoded() else { return false }
        mirrorGroupOpToSiblings(signedBytes)
        for member in state.groups[gIdx].activeMembers
            where member.peerId != myCard.peerId {
            broadcastGroupOp(signedBytes, toPeer: member.peerId, session: session)
        }
        applyPostMutationSideEffects(groupAt: gIdx, sideEffects: sx, session: session)
        Storage.upsertGroup(state.groups[gIdx])
        return true
    }

    /// Admin-only: promote a member to admin.
    @discardableResult
    func promoteToAdmin(groupId: Data, peerIdentity: Data) -> Bool {
        signAndBroadcastRoleOp(
            groupId: groupId,
            peerIdentity: peerIdentity,
            kind: .promoteAdmin(peerId: peerIdentity),
        )
    }

    /// Admin-only: demote an admin back to member, with last-admin
    /// protection (apply rejects if it would brick the group).
    @discardableResult
    func demoteFromAdmin(groupId: Data, peerIdentity: Data) -> Bool {
        signAndBroadcastRoleOp(
            groupId: groupId,
            peerIdentity: peerIdentity,
            kind: .demoteAdmin(peerId: peerIdentity),
        )
    }

    private func signAndBroadcastRoleOp(
        groupId: Data,
        peerIdentity: Data,
        kind: GroupOpKind,
    ) -> Bool {
        guard let session, let myCard,
              let gIdx = groupIndex(forId: groupId)
        else { return false }
        guard state.groups[gIdx].role(of: myCard.peerId) == .admin else { return false }
        guard state.groups[gIdx].members.contains(where: {
            $0.peerId == peerIdentity && $0.status != .removed
        }) else { return false }
        guard guardGroupHierarchy(groupAt: gIdx, operatorIdentity: myCard.peerId, kind: kind) else { return false }
        if myDeviceID != 1 { return forwardGroupOp(groupId: groupId, kind: kind) }

        guard let signedOp = signOp(
            session: session,
            groupId: groupId,
            epoch: state.groups[gIdx].currentEpoch + 1,
            parent: state.groups[gIdx].lastOpDigest,
            operatorIdentity: myCard.peerId,
            priorMemberSetRoot: state.groups[gIdx].memberSetRoot,
            kind: kind,
        ) else { return false }

        var sx = ChatGroup.ApplySideEffects(localIdentityPub: myCard.peerId, localDevice: myDeviceID)
        switch state.groups[gIdx].apply(signedOp, sideEffects: &sx) {
        case .applied:
            break
        case let .rejectedMalformed(reason):
            appendGroupSystem(groupAt: gIdx, String(localized: "Couldn't change this member's role: \(Self.localizedGroupRejection(reason)).", comment: "System line shown inside a group conversation when changing a member role failed. The placeholder is the reason, for example that the last admin cannot be demoted"))
            Storage.upsertGroup(state.groups[gIdx])
            return false
        default:
            // Auth/duplicate/equiv/sig: silent — these mean our own
            // local view drifted from the canonical chain, which
            // shouldn't be possible for an op we just signed.
            return false
        }
        guard let signedBytes = try? signedOp.encoded() else { return false }
        mirrorGroupOpToSiblings(signedBytes)
        for member in state.groups[gIdx].activeMembers
            where member.peerId != myCard.peerId {
            broadcastGroupOp(signedBytes, toPeer: member.peerId, session: session)
        }
        applyPostMutationSideEffects(groupAt: gIdx, sideEffects: sx, session: session)
        Storage.upsertGroup(state.groups[gIdx])
        return true
    }

    // ─── Outbound: invitation accept / decline ──────────────────────

    /// Accept a pending group invitation: clear the
    /// `pendingInvitation` flag, mint our local sender-key chain,
    /// and broadcast our SKDM to every active member. From this
    /// moment on, peers can decrypt our messages and our composer
    /// is unlocked. No-op if the group isn't pending.
    @discardableResult
    func acceptGroupInvitation(groupId: Data, syncToSiblings: Bool = true) -> Bool {
        guard let session, let myCard,
              let gIdx = groupIndex(forId: groupId)
        else { return false }
        guard state.groups[gIdx].pendingInvitation else { return false }
        // Refuse if the admin already removed us while pending —
        // the invitation was withdrawn before we accepted.
        guard state.groups[gIdx].activeMembers.contains(where: { $0.peerId == myCard.peerId }) else {
            return false
        }
        state.groups[gIdx].pendingInvitation = false
        pzLog(
            "[pizzini.group] accept \(short(groupId)):"
                + " enrolling local chain and broadcasting SKDM",
        )
        enrolMyChainOnFirstJoin(groupAt: gIdx, session: session)
        Storage.upsertGroup(state.groups[gIdx])
        // Our other devices join too, each with a chain of its own (13.9).
        if syncToSiblings { sendAccountSync(.groupDecision(groupId: groupId, decision: .accepted)) }
        return true
    }

    /// Decline a pending group invitation: drop the local group
    /// state. We never enrolled a chain so there's nothing to
    /// rotate; remaining members keep showing us as `.pendingSKDM`
    /// until they manually rotate or remove us — the same honesty
    /// constraint as `leaveGroup` (peer-to-peer can't enforce
    /// removal at the other end). No-op if the group isn't pending.
    @discardableResult
    func declineGroupInvitation(groupId: Data, syncToSiblings: Bool = true) -> Bool {
        guard let gIdx = groupIndex(forId: groupId) else { return false }
        guard state.groups[gIdx].pendingInvitation else { return false }
        if syncToSiblings { sendAccountSync(.groupDecision(groupId: groupId, decision: .declined)) }
        pzLog("[pizzini.group] decline \(short(groupId)): removing local group state")
        state.groups.remove(at: gIdx)
        forgetActionLedger(scope: groupId)
        Storage.deleteGroup(id: groupId)
        return true
    }

    /// Counterpart to 1:1 `markRead(contactID:)` for groups: stamp
    /// `lastSeenAt` (drives the unread-count badge), refresh the app
    /// badge, and emit a 0x04 readReceipt to every active member who
    /// has authored at least one inbound row in this group's log
    /// AND for whom we've toggled read-receipts ON in their 1:1
    /// chat. Each per-sender receipt covers the highest pairwise
    /// `messageId` they sent us, so the sender's outbox can mark
    /// every leg of every group message at-or-below that as `readAt`
    /// (Phase 7 rollup picks it up from there).
    ///
    /// The receipt rides each member's existing pairwise sealed-
    /// sender channel — no new wire kind. F-405 symmetric drop on
    /// the receiver: even with our emit, a member who has toggled
    /// receipts OFF for us simply drops the claim.
    func markGroupRead(groupID: Data) {
        guard let gIdx = groupIndex(forId: groupID) else { return }
        let readAt = Date()
        state.groups[gIdx].lastSeenAt = readAt
        Storage.upsertGroup(state.groups[gIdx])
        refreshAppBadge()
        sendReadSync(scope: groupID, upTo: nil, at: readAt)
        // Per-sender highest-messageId scan over the group log.
        var highestPerSender: [Data: (messageId: Data, timestamp: Date)] = [:]
        for row in state.groups[gIdx].log
            where row.side == .peer && row.kind != .system {
            guard let senderPeerId = row.senderPeerId,
                  let mid = row.messageId
            else { continue }
            if let existing = highestPerSender[senderPeerId],
               row.timestamp <= existing.timestamp {
                continue
            }
            highestPerSender[senderPeerId] = (mid, row.timestamp)
        }
        for (sender, info) in highestPerSender {
            guard let cIdx = state.contacts.firstIndex(where: { $0.identityPub == sender }) else {
                // Member who isn't a 1:1 contact of ours — we have
                // no pairwise channel to ship the receipt over.
                // (Practically rare: group invitees must be 1:1-paired
                // by an admin, but a contact-deletion since join could
                // strand a row here.)
                continue
            }
            emitReadReceipt(forContactAt: cIdx, highestMessageId: info.messageId)
        }
    }

    /// Panic-mode counterpart to 1:1 `deleteChat(_:)`: wipe the
    /// group's local log but keep the user's membership and chain
    /// state intact. Mirrors the panic-mode threat model — instant
    /// cleanup of visible content without changing what the rest
    /// of the group sees about us. To actually leave the group the
    /// user goes through `leaveGroup(_:)` (which rotates the chain
    /// and removes the local row); panic intentionally stops short
    /// of that so a recovery from a bad triple-tap is just "you'll
    /// have to scroll up — your participation is unchanged."
    func deleteGroupChat(groupId: Data) {
        guard let gIdx = groupIndex(forId: groupId) else { return }
        let clearedAt = Date()
        guard Storage.deleteAllGroupMessages(groupId: groupId) else {
            appendGroupSystem(groupAt: gIdx, Self.notDeletedText())
            return
        }
        state.groups[gIdx].log.removeAll()
        state.groups[gIdx].lastMessageAt = nil
        state.groups[gIdx].lastSeenAt = clearedAt
        Storage.upsertGroup(state.groups[gIdx])
        sendAccountSync(.chatCleared(scope: groupId), at: clearedAt)
    }

    /// Local-only leave: drop the group from this device. We rotate
    /// our chain first so remaining members can no longer decrypt
    /// our future messages with the chain we abandoned (audit fix
    /// LOW-4) — the rotation broadcast doubles as a courtesy "this
    /// chain is dead" signal even though the group state on remote
    /// peers still lists us as a member.
    ///
    /// To "leave properly" so other members stop sending: ask an
    /// admin to remove you. This action is the security-conscious
    /// fallback when that's not possible (e.g. compromised admin,
    /// urgency, ghosting).
    @discardableResult
    func leaveGroup(groupId: Data, syncToSiblings: Bool = true) -> Bool {
        guard let gIdx = groupIndex(forId: groupId) else { return false }
        // Best-effort rotation before we drop the group. If we have
        // no chain yet (never sent a message) the rotation is a
        // no-op.
        if state.groups[gIdx].myCurrentDistributionId != nil {
            rotateMyGroupChain(groupId: groupId)
        }
        // Re-lookup; rotateMyGroupChain may have mutated the array.
        if let gIdx2 = groupIndex(forId: groupId) {
            guard Storage.deleteGroup(id: groupId) else {
                appendGroupSystem(groupAt: gIdx2, Self.notDeletedText())
                return false
            }
            state.groups.remove(at: gIdx2)
            forgetActionLedger(scope: groupId)
        }
        if syncToSiblings { sendAccountSync(.groupDecision(groupId: groupId, decision: .left)) }
        return true
    }

    // ─── Outbound: send + rotate ────────────────────────────────────

    /// Encrypt `text` with our group sender-key chain and fan out
    /// sealed-sender envelopes to every active member except self.
    /// Skips recipients we have no v2 chain for (logged as a system
    /// row on the local group log; outbox+retry pending).
    /// Refuses to send if the local user is no longer an active
    /// member of the group (audit fix HIGH-3).
    @discardableResult
    func sendGroupMessage(groupId: Data, text: String, replyTo: Data? = nil) -> Bool {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return false }
        // After a restore our old sender-key chain is gone (see
        // `invalidateRestoredGroupChains`): hold the message, in the database,
        // until the new chain exists and was distributed.
        if let gIdx = groupIndex(forId: groupId), groupNeedsFreshChain(at: gIdx) {
            return holdGroupMessage(groupAt: gIdx, text: trimmed, replyTo: replyTo)
        }
        let plaintext: Data
        let kind: RelayClient.InnerEnvelopeKind
        if let replyTo {
            // A reply rides the versioned action tag (`groupAction`,
            // 0x11): `groupChat` plaintext has no type byte.
            guard let tagged = try? MessageActionCodec.encodeGroupPlaintext(.reply(target: replyTo, text: trimmed)) else {
                return false
            }
            plaintext = tagged
            kind = .groupAction
        } else {
            plaintext = Data(trimmed.utf8)
            kind = .groupChat
        }
        return fanOutGroupPayload(groupId: groupId, kind: kind, plaintext: plaintext) { ciphertext, groupMessageId, myPeerId in
            PersistedMessage(
                side: .me,
                text: trimmed,
                kind: .whisper,
                bytes: ciphertext.count,
                groupMessageId: groupMessageId,
                replyTo: replyTo,
                refId: MessageActionCodec.groupReferenceId(
                    groupId: groupId, senderIdentity: myPeerId, senderKeyMessage: ciphertext,
                ),
            )
        }
    }

    /// Send an edit, delete for everyone or reaction to the group. The
    /// caller applies the local effect after this returns `true`.
    @discardableResult
    func sendGroupAction(groupId: Data, action: MessageAction, sentAt: Date = Date()) -> Bool {
        guard let plaintext = try? MessageActionCodec.encodeGroupPlaintext(action, sentAtMs: messageActionStamp(sentAt)) else { return false }
        return fanOutGroupPayload(groupId: groupId, kind: .groupAction, plaintext: plaintext, makeRow: nil)
    }

    /// Shared gate + encrypt + fan-out for group sends. `makeRow` builds
    /// the local log row (nil for actions, which add no row).
    private func fanOutGroupPayload(
        groupId: Data,
        kind: RelayClient.InnerEnvelopeKind,
        plaintext: Data,
        makeRow: ((_ ciphertext: Data, _ groupMessageId: Data, _ myPeerId: Data) -> PersistedMessage)?,
    ) -> Bool {
        guard let session, let myCard,
              let gIdx = groupIndex(forId: groupId)
        else { return false }

        // HIGH-3: refuse if we're not an active member of the group.
        // The chain may still be installed in libsignal's store but a
        // removed member must not be able to keep posting.
        guard state.groups[gIdx].activeMembers.contains(where: { $0.peerId == myCard.peerId }) else {
            appendGroupSystem(groupAt: gIdx, String(localized: "You are no longer a member of this group.", comment: "System line shown inside a group conversation when the local user tries to post after having been removed from the group"))
            Storage.upsertGroup(state.groups[gIdx])
            return false
        }
        // Refuse while the invitation is pending — the user hasn't
        // tapped Join yet, so no chain has been minted and no SKDM
        // has been broadcast. The composer in `GroupChatView` is
        // also disabled in this state; this guard is the runtime
        // backstop.
        guard !state.groups[gIdx].pendingInvitation else {
            return false
        }

        // Periodic-rotation gate.
        if shouldRotateBeforeSend(groupAt: gIdx) {
            rotateMyGroupChain(groupId: groupId)
        }
        guard let myDist = state.groups[gIdx].myCurrentDistributionId else {
            appendGroupSystem(groupAt: gIdx, String(localized: "Group encryption isn't ready yet — waiting for keys to arrive from other members.", comment: "System line shown inside a group conversation when the group encryption keys of the other members have not arrived yet"))
            Storage.upsertGroup(state.groups[gIdx])
            return false
        }
        // Every group text and action carries the chain head of this device in front (PROTOCOL 13.6): the receivers
        // compare it with their own chain. Read here, under the gates above, so epoch and digest are the ones the
        // gates judged. The transcript to our own devices below is built from `plaintext` and stays without it.
        guard let headed = GroupChatHead.wrap(
            epoch: state.groups[gIdx].currentEpoch, lastOpDigest: state.groups[gIdx].lastOpDigest, plaintext: plaintext,
        ) else {
            diagLog("group", "send to \(short(groupId)) refused: the chain head of this group is not 32 bytes")
            return false
        }
        guard let ciphertext = try? session.groupEncrypt(distributionId: myDist, plaintext: headed) else {
            appendGroupSystem(groupAt: gIdx, String(localized: "Couldn't encrypt this message. Try sending it again.", comment: "System line shown inside a group conversation when encrypting a group message failed"))
            Storage.upsertGroup(state.groups[gIdx])
            return false
        }
        persistSession()
        let body = GroupEnvelope.encodeGroupChat(groupId: groupId, senderKeyMessage: ciphertext)
        var inner = Data([kind.rawValue])
        inner.append(body)
        let recipients = state.groups[gIdx].activeMembers
            .map(\.peerId)
            .filter { $0 != myCard.peerId }
        pzLog(
            "[pizzini.group] sendGroupMessage \(short(groupId)):"
                + " \(plaintext.count) B plaintext, ciphertext \(ciphertext.count) B,"
                + " fanning out to \(recipients.count) member(s):"
                + " " + recipients.map { short($0) }.joined(separator: ", "),
        )
        var skipped: [String] = []
        // Stable per-logical-message id stamped on every pairwise leg
        // so the chat row can roll up status across the fan-out via
        // `OutboxStore.groupMessageStatus(forId:)`.
        let groupMessageId = ChatStore.makeGroupMessageId()
        lastGroupSendId = groupMessageId
        let now = Date()
        // Fan-out timing jitter (audit MED-1 metadata finding): the
        // legacy tight loop fired N sealed SENDs back-to-back over one
        // HELLO'd connection, letting a passive relay reconstruct
        // group membership perfectly from the timing burst. Each leg
        // now ships on its own dispatch-after with a random offset in
        // [0, fanoutJitterCap]; over the cover-frame ticker's 30 s
        // budget this dissolves a burst-of-N into N independent
        // sealed SENDs indistinguishable from N separate 1:1 sends.
        // Synchronously persist outbox entries up-front so a force-
        // quit during the jitter window doesn't lose the row.
        let fanoutJitterCap: TimeInterval = 25.0
        // Collect every leg's OutboxEntry first, then persist them all
        // in a single transaction. With FULL synchronous mode each
        // per-row upsert was its own fsync; for a group of N members
        // that was N disk round-trips serially blocking the MainActor.
        // The batched form is one fsync. Atomicity is strictly
        // stronger — either every leg persists or none do, so a
        // crash mid-fanout never leaves a partial group send.
        var entriesToPersist: [OutboxEntry] = []
        struct LegContext: Sendable {
            let messageId: Data
            let recipient: Data
            let sealed: Data
            let token: Data
            let ttl: UInt32
            let companions: [OutboxCompanion]
        }
        var legContexts: [LegContext] = []
        for recipient in recipients {
            guard let cIdx = state.contacts.firstIndex(where: { $0.identityPub == recipient }),
                  let token = v2TokenWire(forContactAt: cIdx)
            else {
                skipped.append(short(recipient))
                continue
            }
            let messageId = ChatStore.makeGroupMessageId()
            let ttl = state.contacts[cIdx].ttlSeconds
            do {
                let sealed = try session.encryptSealed(
                    peer: recipient,
                    messageId: messageId,
                    plaintext: inner,
                )
                // The same sender-key ciphertext for the member's other devices.
                let companions = sealCompanions(forContactAt: cIdx, messageId: messageId, inner: inner, ttl: ttl)
                let entry = OutboxEntry(
                    messageId: messageId,
                    recipientPeerId: recipient,
                    sealedCiphertext: sealed,
                    token: token,
                    ttl: TimeInterval(ttl),
                    sentAt: now,
                    retries: 0,
                    deliveredAt: nil,
                    failedAt: nil,
                    relayedAt: nil,
                    groupMessageId: groupMessageId,
                    companions: companions.isEmpty ? nil : companions,
                )
                outbox.entries[messageId] = entry
                entriesToPersist.append(entry)
                legContexts.append(LegContext(
                    messageId: messageId,
                    recipient: recipient,
                    sealed: sealed,
                    token: token,
                    ttl: ttl,
                    companions: companions,
                ))
            } catch {
                pzLog("[pizzini] group fan-out failed for \(short(recipient)): \(error)")
            }
        }
        // One fsync for the whole group send instead of N. Atomic by
        // construction.
        Storage.batchUpsertOutboxEntries(entriesToPersist)
        for leg in legContexts {
            let delay = Double.random(in: 0...fanoutJitterCap)
            // Bound to the identity that sealed the leg: a duress wipe or an identity reset during the jitter
            // sleep cancels it, so the old identity's ciphertext never goes out over the new identity's connections.
            runIdentityBound(afterSeconds: delay) { store in
                // The token of the leg was minted when the leg was made, up to 25 s ago. A 1:1 text to the same member sent
                // meanwhile used a higher token of the same chain, and the relay accepts the tokens of a chain only in rising
                // order: it drops a lower one without an answer. So the leg takes a fresh token now, right before it ships
                // (mint and send run without a suspension in between on the main actor). The old one stays unused, a gap in
                // the chain is fine. Without a chain left the old token is tried, and the retry walk covers a drop.
                let token = store.state.contacts.firstIndex(where: { $0.identityPub == leg.recipient })
                    .flatMap { store.v2TokenWire(forContactAt: $0) } ?? leg.token
                let relayedCount = store.sendSealedToRelays(
                    toPeer: leg.recipient,
                    sealedCiphertext: leg.sealed,
                    ttlSeconds: leg.ttl,
                    baseToken: token,
                )
                store.sendCompanions(toPeer: leg.recipient, companions: leg.companions, ttl: leg.ttl)
                // Relays can drop during the fan-out jitter sleep above;
                // only stamp relayedAt if the leg actually left a socket,
                // else keep it pending so the retry walk re-sends it
                // rather than showing a false ✓ for a dropped message.
                guard relayedCount > 0 else { return }
                if var updated = store.outbox.entries[leg.messageId] {
                    updated.relayedAt = Date()
                    updated.token = Data() // F-505: scrub once relayed
                    updated.companions = updated.companions?.map { var c = $0; c.token = Data(); return c }
                    store.outbox.entries[leg.messageId] = updated
                    Storage.upsertOutboxEntry(updated)
                }
            }
        }
        // Append our own log row. Self-attributed messages render
        // without the "Name: " prefix in the chat view. The
        // `groupMessageId` stamp lets the bubble render-time lookup
        // fan in the per-recipient outbox status to a single icon.
        if let makeRow {
            let myRow = makeRow(ciphertext, groupMessageId, myCard.peerId)
            state.groups[gIdx].log.append(myRow)
            state.groups[gIdx].lastMessageAt = Date()
            Storage.appendGroupMessage(groupId: state.groups[gIdx].id, myRow)
        }
        // Our other devices show the same message (the plaintext, not the sender-key
        // ciphertext: they hold no chain of this device, and need none).
        if let transcript = MessageActionCodec.transcriptInner(groupKind: kind, groupPlaintext: plaintext) {
            sendTranscripts(
                recipient: groupId,
                messageId: MessageActionCodec.groupReferenceId(groupId: groupId, senderIdentity: myCard.peerId, senderKeyMessage: ciphertext),
                sentAt: now, inner: transcript,
            )
        }
        state.groups[gIdx].sentSinceRotation &+= 1
        if !skipped.isEmpty {
            appendGroupSystem(
                groupAt: gIdx,
                String(localized: "Sent to \(recipients.count - skipped.count)/\(recipients.count) members. These members haven't sent their keys yet: \(skipped.joined(separator: ", ")).", comment: "System line shown inside a group conversation after sending a message that could not be delivered to every member. Placeholders: number of members reached, total members, comma separated list of member names"),
            )
        }
        Storage.upsertGroup(state.groups[gIdx])
        return true
    }

    /// Send a chunked file attachment to the named group. Mirrors
    /// `sendGroupMessage` for the gate / rotation / fan-out pattern
    /// and `sendFile` for the off-main strip + chunk pass:
    ///
    /// 1. Send-side trust gates (mirror `sendGroupMessage`): refuse
    ///    if the local user is no longer an active member or the
    ///    invitation is still pending. Audit HIGH-3.
    /// 2. Periodic-rotation hygiene: if `shouldRotateBeforeSend`,
    ///    rotate the chain BEFORE the off-main pass so all chunks
    ///    of this attachment ride the post-rotation chain.
    /// 3. Off-main: read bytes, sanitize filename, classify tier,
    ///    metadata-strip (Tier-3 strip on a 4K video can take
    ///    seconds), and slice into ≤64 KB plaintext chunks.
    /// 4. Main hop: for each chunk, `groupEncrypt` once with our
    ///    chain, wrap in the `groupFileChunk = 0x0A` inner envelope,
    ///    fan out to every active member except self as N
    ///    independent pairwise sealed-sender envelopes. Per-recipient
    ///    delivery-token depletion is silently skipped (mirrors
    ///    `sendGroupMessage`'s skipped-member handling); recipient
    ///    sees a partial transfer that times out at the 24h
    ///    reassembler TTL — no user-visible "out of tokens" dialog.
    /// 5. Append a single `.attachment` `PersistedMessage` to the
    ///    group log. Outbox+retry is deferred to v2 (the brief is
    ///    explicit: each chunk is fire-and-forget at the sender).
    @discardableResult
    func sendGroupAttachment(groupId: Data, attachmentURL: URL, caption: String?, prefetched: Data? = nil, mimeOverride: String? = nil) -> Bool {
        // Precondition: session + relay must exist so the off-main
        // strip pass isn't wasted; we re-resolve both inside
        // `shipPreparedGroupAttachment` after the hop because those
        // properties are mutable across foreground re-arms.
        guard session != nil, let myCard, !relays.isEmpty,
              let gIdx = groupIndex(forId: groupId)
        else { return false }
        // HIGH-3: refuse if we're no longer an active member.
        guard state.groups[gIdx].activeMembers.contains(where: { $0.peerId == myCard.peerId }) else {
            appendGroupSystem(groupAt: gIdx, String(localized: "You are no longer a member of this group.", comment: "System line shown inside a group conversation when the local user tries to post after having been removed from the group"))
            Storage.upsertGroup(state.groups[gIdx])
            return false
        }
        // Refuse while pending — composer is also disabled in this
        // state, this is the runtime backstop.
        guard !state.groups[gIdx].pendingInvitation else { return false }

        // Sanitize filename at the boundary; the receiver re-sanitizes
        // (defence in depth) but the sender side gets a clean
        // rendering immediately and the wire bytes can never carry an
        // RTL-override / path-separator name.
        let rawFilename = attachmentURL.lastPathComponent
        let safeName = FilenameSanitizer.sanitize(rawFilename)
        if AttachmentTierClassifier.isBlockedAtSend(filename: safeName) {
            appendGroupSystem(
                groupAt: gIdx,
                String(localized: "Can't send \(safeName): files of this type can run when tapped on iOS. Pizzini blocks them at send.", comment: "System line shown inside a group conversation when an attachment of a blocked type was refused. The placeholder is the file name"),
            )
            Storage.upsertGroup(state.groups[gIdx])
            return false
        }
        let mime = mimeOverride ?? mimeTypeForFilename(safeName)
        let tier = AttachmentTierClassifier.tier(forFilename: safeName)
        let captionText = caption?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""

        // Periodic-rotation gate. Rotate BEFORE the off-main pass so
        // every chunk of this attachment uses the same (post-rotation)
        // chain. A rotation mid-attachment would force the receiver
        // to install a fresh chain partway through, which the
        // groupDecrypt path can handle but is needlessly noisy.
        if shouldRotateBeforeSend(groupAt: gIdx) {
            rotateMyGroupChain(groupId: groupId)
        }

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            // Off-main: read + (optionally) strip metadata.
            let raw: Data
            do {
                raw = try prefetched ?? Data(contentsOf: attachmentURL, options: [.mappedIfSafe])
            } catch {
                Task { @MainActor [weak self] in
                    self?.appendGroupSystem(groupId: groupId, text: String(localized: "Couldn't read \(safeName). Try sending it again.", comment: "System line shown inside a group conversation when an attachment file could not be read. The placeholder is the file name"))
                }
                return
            }
            let bytes: Data
            do {
                bytes = try MetadataStripper.stripped(
                    raw, filename: safeName, mimeType: mime
                )
            } catch MetadataStripper.StripError.unsupportedMedia {
                Task { @MainActor [weak self] in
                    self?.appendGroupSystem(groupId: groupId, text: String(localized: "Pizzini can't remove hidden info from this kind of file, so it was not sent. Send a JPEG, PNG, MP4 or M4A instead.", comment: "System line shown inside a group conversation when a photo, video or audio file is refused because its hidden information (location, time, device) cannot be removed"))
                }
                return
            } catch {
                Task { @MainActor [weak self] in
                    self?.appendGroupSystem(groupId: groupId, text: String(localized: "Couldn't process \(safeName) before sending. Try a different file.", comment: "System line shown inside a group conversation when removing metadata from an attachment failed. The placeholder is the file name"))
                }
                return
            }
            var aidBytes = [UInt8](repeating: 0, count: 16)
            _ = aidBytes.withUnsafeMutableBufferPointer { ptr in
                SecRandomCopyBytes(kSecRandomDefault, ptr.count, ptr.baseAddress!)
            }
            let attachmentId = Data(aidBytes)
            let chunkSize = FileChunkEnvelope.maxChunkPlaintextBytes
            let totalSize = bytes.count
            let chunkCount = max(1, (totalSize + chunkSize - 1) / chunkSize)
            if UInt32(chunkCount) > FileChunkEnvelope.maxChunkCount {
                Task { @MainActor [weak self] in
                    self?.appendGroupSystem(
                        groupId: groupId,
                        text: String(localized: "\(safeName) is too large (\(totalSize) bytes; max \(FileChunkEnvelope.maxChunkPlaintextBytes * Int(FileChunkEnvelope.maxChunkCount))).", comment: "System line shown inside a group conversation when an attachment exceeds the size limit. Placeholders: file name, file size in bytes, maximum size in bytes"),
                    )
                }
                return
            }
            var working: [Data] = []
            working.reserveCapacity(chunkCount)
            for i in 0..<chunkCount {
                let start = i * chunkSize
                let end = min(start + chunkSize, totalSize)
                working.append(bytes.subdata(in: start..<end))
            }
            // Stage a sender-side sandbox copy so the local row can
            // present Save-to-Files / Preview after send. Subject to
            // the 7d sandbox TTL like inbound attachments — chat row
            // stays past that, just without the bytes. The copy is sealed
            // like received files; there is no plaintext fallback.
            let outboundRelPath = AttachmentSandbox.storeOutboundCopy(
                attachmentId: attachmentId, safeName: safeName, bytes: bytes,
            )
            let preparedChunks = working
            Task { @MainActor [weak self] in
                self?.shipPreparedGroupAttachment(
                    groupId: groupId,
                    attachmentId: attachmentId,
                    sanitizedFilename: safeName,
                    mime: mime,
                    tier: tier,
                    chunks: preparedChunks,
                    totalSize: UInt64(totalSize),
                    captionText: captionText,
                    sandboxRelPath: outboundRelPath,
                )
            }
        }
        return true
    }

    /// Main-actor continuation of `sendGroupAttachment`. For each
    /// chunk: `groupEncrypt` once → wrap in `groupFileChunk` →
    /// fan out per active member as a 1:1 sealed envelope.
    @MainActor
    private func shipPreparedGroupAttachment(
        groupId: Data,
        attachmentId: Data,
        sanitizedFilename: String,
        mime: String,
        tier: AttachmentTier,
        chunks: [Data],
        totalSize: UInt64,
        captionText: String,
        sandboxRelPath: String?,
    ) {
        guard let session, let myCard,
              let gIdx = groupIndex(forId: groupId)
        else { return }
        // Re-check gates after the off-main hop: state may have
        // mutated (e.g. a RemoveMember-self landed while we were
        // stripping). HIGH-3 still applies.
        guard state.groups[gIdx].activeMembers.contains(where: { $0.peerId == myCard.peerId }) else {
            appendGroupSystem(groupAt: gIdx, String(localized: "You are no longer a member of this group.", comment: "System line shown inside a group conversation when the local user tries to post after having been removed from the group"))
            Storage.upsertGroup(state.groups[gIdx])
            return
        }
        guard !state.groups[gIdx].pendingInvitation else { return }
        guard let myDist = state.groups[gIdx].myCurrentDistributionId else {
            appendGroupSystem(groupAt: gIdx, String(localized: "Group encryption isn't ready yet — waiting for keys to arrive from other members.", comment: "System line shown inside a group conversation when the group encryption keys of the other members have not arrived yet"))
            Storage.upsertGroup(state.groups[gIdx])
            return
        }

        let chunkCountU32 = UInt32(chunks.count)
        let recipients = state.groups[gIdx].activeMembers
            .map(\.peerId)
            .filter { $0 != myCard.peerId }
        // Stable id for the whole logical group attachment. Every
        // outbox leg (chunkCount × recipients legs total) shares it
        // so the chat row can roll up status across the entire fan-
        // out via `OutboxStore.groupMessageStatus(forId:)`.
        let groupMessageId = ChatStore.makeGroupMessageId()
        let now = Date()
        diagLog("group", "sendGroupAttachment \(short(groupId)):"
            + " aid=\(short(attachmentId)) filename=\"\(sanitizedFilename)\""
            + " size=\(totalSize) chunks=\(chunkCountU32) tier=\(tier.rawValue)"
            + " fan-out=\(recipients.count) member(s)")

        var perRecipientSkippedChunks: [Data: Int] = [:]
        for i in 0..<chunks.count {
            let envelope = FileChunkEnvelope(
                attachmentId: attachmentId,
                totalSize: totalSize,
                chunkIndex: UInt32(i),
                chunkCount: chunkCountU32,
                mime: mime,
                filename: sanitizedFilename,
                chunkBytes: chunks[i],
            )
            let plaintext = envelope.encode()
            let ciphertext: Data
            do {
                ciphertext = try session.groupEncrypt(distributionId: myDist, plaintext: plaintext)
            } catch {
                appendGroupSystem(groupAt: gIdx, String(localized: "Couldn't encrypt chunk \(i)/\(chunks.count) of this attachment. Try sending it again.", comment: "System line shown inside a group conversation when encrypting a piece of an attachment failed. Placeholders: chunk number, total chunks"))
                Storage.upsertGroup(state.groups[gIdx])
                return
            }
            // Persist the chain advance immediately. A force-quit
            // between groupEncrypt and persist would otherwise roll
            // back the on-disk chain by one step, and the next
            // outbound chunk would reuse a chain key the receiver
            // has already consumed.
            persistSession()
            let body = GroupEnvelope.encodeGroupFileChunk(
                groupId: groupId, senderKeyMessage: ciphertext)
            var inner = Data([RelayClient.InnerEnvelopeKind.groupFileChunk.rawValue])
            inner.append(body)
            // Our other devices get the chunk in the clear (inside their own sealed channel).
            sendTranscripts(
                recipient: groupId, messageId: ChatStore.makeGroupMessageId(), sentAt: now,
                inner: Data([RelayClient.InnerEnvelopeKind.fileChunk.rawValue]) + plaintext, backlog: false,
            )
            // Per-recipient pairwise wrap + send.
            for recipient in recipients {
                guard let cIdx = state.contacts.firstIndex(where: { $0.identityPub == recipient }) else {
                    perRecipientSkippedChunks[recipient, default: 0] += 1
                    continue
                }
                guard let token = v2TokenWire(forContactAt: cIdx) else {
                    // Silent-drop per the brief. The diagLog buffer in
                    // Settings → Diagnostics surfaces it for users
                    // debugging "why did Bob's screen show a partial
                    // attachment?" without a user-visible quota dialog.
                    perRecipientSkippedChunks[recipient, default: 0] += 1
                    continue
                }
                let messageId = ChatStore.makeGroupMessageId()
                let ttl = state.contacts[cIdx].ttlSeconds
                do {
                    let sealed = try session.encryptSealed(
                        peer: recipient,
                        messageId: messageId,
                        plaintext: inner,
                    )
                    var entry = OutboxEntry(
                        messageId: messageId,
                        recipientPeerId: recipient,
                        sealedCiphertext: sealed,
                        token: token,
                        ttl: TimeInterval(ttl),
                        sentAt: now,
                        retries: 0,
                        deliveredAt: nil,
                        failedAt: nil,
                        relayedAt: nil,
                        attachmentId: attachmentId,
                        chunkIndex: UInt32(i),
                        chunkCount: chunkCountU32,
                        groupMessageId: groupMessageId,
                    )
                    outbox.entries[messageId] = entry
                    Storage.upsertOutboxEntry(entry)
                    let relayedCount = sendSealedToRelays(
                        toPeer: recipient,
                        sealedCiphertext: sealed,
                        ttlSeconds: ttl,
                        baseToken: token,
                    )
                    sendChunkCompanions(forContactAt: cIdx, inner: inner)
                    // Only mark relayed if a relay actually took the chunk
                    // (a relay can drop mid fan-out). Otherwise leave it
                    // pending for the retry walk instead of a false ✓ that
                    // never re-sends and leaves the recipient incomplete.
                    if relayedCount > 0 {
                        entry.relayedAt = now
                        entry.token = Data() // F-505 scrub-on-relay
                    }
                    outbox.entries[messageId] = entry
                    Storage.upsertOutboxEntry(entry)
                } catch {
                    pzLog(
                        "[pizzini] group attachment fan-out failed for \(short(recipient))"
                            + " chunk \(i)/\(chunks.count): \(error)",
                    )
                    perRecipientSkippedChunks[recipient, default: 0] += 1
                }
            }
            // Persist again after the per-chunk fan-out: each
            // `encryptSealed` advanced a 1:1 ratchet that must hit
            // disk before we move on to the next chunk.
            persistSession()
        }
        if !perRecipientSkippedChunks.isEmpty {
            // Diagnostic-only: surface in the in-app Diagnostics
            // ring buffer so users can see why a recipient saw a
            // partial transfer. No system row in the chat — silent
            // drop matches the 1:1 attachment behaviour today.
            for (peer, dropped) in perRecipientSkippedChunks {
                diagLog("group", "sendGroupAttachment \(short(groupId)):"
                    + " \(short(peer)) dropped \(dropped)/\(chunkCountU32) chunk(s)"
                    + " (chain missing/exhausted or unpaired)")
            }
        }
        // Single `.attachment` chat row for the sender — captions
        // (if any) ride on the row text the same way 1:1 sendFile
        // surfaces them locally. Receivers see the attachment row
        // without the caption (parity with 1:1; lifting the caption
        // into a paired text envelope is future work).
        let info = AttachmentInfo(
            attachmentId: attachmentId,
            filename: sanitizedFilename,
            byteSize: totalSize,
            mime: mime,
            tier: tier,
            sandboxRelativePath: sandboxRelPath,
            isInbound: false,
        )
        let row = PersistedMessage(
            side: .me,
            text: captionText,
            kind: .attachment,
            bytes: Int(totalSize),
            attachment: info,
            groupMessageId: groupMessageId,
        )
        state.groups[gIdx].log.append(row)
        state.groups[gIdx].lastMessageAt = row.timestamp
        // sendGroupMessage bumps `sentSinceRotation` per send. Bump
        // by chunkCount here so the periodic-rotation threshold
        // (`ChatGroup.rotationMessageThreshold`) is reached at the
        // intuitive cadence regardless of attachment vs text mix.
        state.groups[gIdx].sentSinceRotation &+= chunkCountU32
        Storage.appendGroupMessage(groupId: state.groups[gIdx].id, row)
        Storage.upsertGroup(state.groups[gIdx])
    }

    /// Process an inbound `groupFileChunk = 0x0A` envelope. Same
    /// trust ladder as `handleGroupChat`:
    ///
    /// 1. Decode body → `(groupId, ciphertext)`.
    /// 2. Resolve local `ChatGroup` for the named groupId — drop if
    ///    we don't have one.
    /// 3. CRITICAL-2 membership gate: drop if sender is not an
    ///    active (non-removed) member. Any 1:1-paired peer who has
    ///    previously installed a chain with us could otherwise
    ///    inject content into a group log they know the ID of.
    /// 4. `pendingInvitation` gate: DROP the chunk before decrypting
    ///    (no decrypt, no database write). Mirrors `handleGroupChat`'s
    ///    accept-later-no-backlog behaviour.
    /// 5. Decrypt, parse `FileChunkEnvelope`, feed
    ///    `groupReassembler`. Capture `(peer, attachmentId) →
    ///    groupId` on first chunk and verify on every subsequent
    ///    chunk so a sender flipping the groupId mid-transfer is
    ///    treated as hostile.
    /// 6. On `.complete`, append a single `.attachment`
    ///    `PersistedMessage` to the group log via
    ///    `ChatGroup.appendIncomingAttachment` — `senderPeerId`
    ///    populated so the group view's render-time member-name
    ///    resolution (`memberDisplayName`) works.
    func handleGroupFileChunk(payload: Data, fromPeer sender: Data) {
        guard let session else { return }
        guard let parsed = GroupEnvelope.decodeGroupFileChunk(payload) else {
            pzLog("[pizzini.group] groupFileChunk ← \(short(sender)): malformed body")
            return
        }
        let (groupId, ciphertext) = parsed
        guard let gIdx = groupIndex(forId: groupId) else {
            pzLog(
                "[pizzini.group] groupFileChunk ← \(short(sender)):"
                    + " unknown group \(short(groupId)), dropping",
            )
            return
        }
        // CRITICAL-2 membership gate.
        guard state.groups[gIdx].acceptsIncomingMessage(from: sender) else {
            pzLog(
                "[pizzini.group] groupFileChunk ← \(short(sender)) for \(short(groupId)):"
                    + " DROPPED — sender is not an active member",
            )
            return
        }
        // Cross-group binding gate — same rationale as `handleGroupChat`.
        // `groupId` is a routing hint; `groupDecrypt` resolves the
        // chain by the ciphertext header's `distribution_id`. Reject
        // any chunk whose header distribution-id is not the one
        // recorded for this sender in this group, so an attachment
        // chunk produced for group G can only ever be decrypted-and-
        // reassembled in group G. nil on either side is fail-closed.
        guard let ctDistId = GroupEnvelope.distributionId(fromSenderKeyMessage: ciphertext),
              state.groups[gIdx].acceptsDistId(ctDistId, from: sender),
              // Reject a dist-id that is also bound to this sender in a
              // DIFFERENT group (current or history): accepting it here
              // while it is renderable there is the cross-group splice
              // F-GRP-05 blocks at install — re-checked here because the
              // history relaxation can otherwise re-open it.
              !Self.distributionIdCollidesAcrossGroups(
                  state.groups, targetGroupId: groupId, sender: sender, dist: ctDistId,
              ) else {
            pzLog(
                "[pizzini.group] groupFileChunk ← \(short(sender)) for \(short(groupId)):"
                    + " DROPPED — sender-key distribution-id does not match this group",
            )
            return
        }
        // pendingInvitation: dropped before decrypting, same rationale as `receiveGroupSenderKeyPayload`.
        if state.groups[gIdx].pendingInvitation {
            return
        }
        let plaintext: Data
        do {
            plaintext = try session.groupDecrypt(senderIdentity: sender, senderDevice: inboundDevice, ciphertext: ciphertext)
        } catch {
            diagLog("group", "groupFileChunk ← \(short(sender)) for \(short(groupId)):"
                + " DECRYPT FAILED — \(error). Likely cause: SKDM never arrived from this sender.")
            surfaceUndecryptable(groupAt: gIdx, sender: sender, error: error)
            return
        }
        persistSession()
        let envelope: FileChunkEnvelope
        do {
            envelope = try FileChunkEnvelope.decode(plaintext)
        } catch {
            pzLog(
                "[pizzini.group] groupFileChunk ← \(short(sender)) for \(short(groupId)):"
                    + " malformed FileChunkEnvelope — \(error). Dropped.",
            )
            return
        }
        guard let outcome = feedGroupChunk(envelope, fromPeer: sender, groupId: groupId) else { return }
        switch outcome {
        case .progress:
            // Mid-attachment — quiet. The completion arm renders the
            // single chat row when every chunk has landed.
            break
        case .complete(let completion):
            let safeName = completion.sanitizedFilename
            let relPath = sandboxRelativePath(forURL: completion.url)
            if isTombstoned(scope: groupId, refs: [completion.attachmentId], author: sender) {
                pzLog("[pizzini.group] dropped a retransmitted attachment that was deleted")
                if let relPath, !attachmentPathIsReferenced(relPath) {
                    AttachmentSandbox.eraseStoredFile(relativePath: relPath)
                }
                break
            }
            let newRow = state.groups[gIdx].appendIncomingAttachment(
                attachmentId: completion.attachmentId,
                filename: safeName,
                byteSize: completion.totalSize,
                mime: completion.mime,
                tier: completion.tier,
                sandboxRelativePath: relPath,
                senderPeerId: sender,
            )
            Storage.appendGroupMessage(groupId: groupId, newRow)
            Storage.upsertGroup(state.groups[gIdx])
            applyPendingActions(forNewRowId: newRow.id, groupAt: gIdx)
            enforceReceivedAttachmentBudget()
            maybeFireBackgroundHaptic(forIncoming: .group(groupId: groupId))
            pzLog(
                "[pizzini.group] received attachment \(safeName) (\(completion.totalSize) bytes,"
                    + " tier=\(completion.tier.rawValue)) for group \(short(groupId)) from \(short(sender))",
            )
        case .rejected(let reason):
            pzLog("[pizzini.group] group reassembler rejected chunk: \(reason)")
            if reason == .storageFailed, shouldReportStorageFailure(envelope.attachmentId) {
                let name = state.groups[gIdx].members.first { $0.peerId == sender }?.displayName ?? short(sender)
                appendGroupSystem(groupAt: gIdx, Self.fileNotSavedText(from: name))
            }
        }
    }

    /// Route one group chunk to the reassembler. The first chunk of a transfer
    /// fixes the group it belongs to; a sender who changes it mid-transfer
    /// loses the transfer (nil). An entry exists only while the reassembler
    /// holds the transfer open, so its limits bound this table too.
    func feedGroupChunk(
        _ envelope: FileChunkEnvelope, fromPeer sender: Data, groupId: Data
    ) -> AttachmentReassembler.FeedResult? {
        let routingKey = sender + envelope.attachmentId
        if let prior = groupAttachmentRouting[routingKey], prior != groupId {
            pzLog(
                "[pizzini.group] groupFileChunk ← \(short(sender)):"
                    + " groupId flip mid-attachment for aid=\(short(envelope.attachmentId))"
                    + " (prior=\(short(prior)) new=\(short(groupId))) — discarding partial",
            )
            groupReassembler.discard(peer: sender, attachmentId: envelope.attachmentId)
            groupAttachmentRouting.removeValue(forKey: routingKey)
            return nil
        }
        let outcome = groupReassembler.feed(envelope: envelope, fromPeer: sender)
        switch outcome {
        case .progress:
            groupAttachmentRouting[routingKey] = groupId
        case .complete:
            groupAttachmentRouting.removeValue(forKey: routingKey)
        case .rejected:
            // A duplicate of an open transfer leaves it open.
            if !groupReassembler.isOpen(peer: sender, attachmentId: envelope.attachmentId) {
                groupAttachmentRouting.removeValue(forKey: routingKey)
            }
        }
        return outcome
    }

    // MARK: - Restore: never reuse a restored sender-key chain

    /// A restored backup holds our sender-key chain as it was at backup time. The
    /// members' copies of it moved on, so encrypting with it would reuse keys they
    /// already consumed. Each group therefore forgets its current chain id; the
    /// old chain stays in the libsignal blob but nothing refers to it any more
    /// (`groupEncrypt` is always called with `myCurrentDistributionId`). A fresh
    /// chain is minted by `renewGroupChainAfterRestore` once a pairwise session
    /// with a member exists, and its SKDM goes out over that session.
    ///
    /// Receiving needs nothing: the members' chains in the restored state are
    /// older than the senders' current ones, and a sender-key message ahead of the
    /// stored iteration decrypts (libsignal derives forward, up to 2000 steps).
    /// Our re-shipped SKDM (`mySkdmRecipients` is cleared) makes the members
    /// reply with theirs where the bidirectional hook applies; a chain more
    /// than 2000 messages ahead recovers at the sender's next rotation.
    func invalidateRestoredGroupChains() {
        for gIdx in state.groups.indices {
            state.groups[gIdx].myCurrentDistributionId = nil
            state.groups[gIdx].mySkdmRecipients = []
            state.groups[gIdx].sentSinceRotation = 0
            Storage.upsertGroup(state.groups[gIdx])
        }
    }

    /// True while we are an active member without a current chain of our own.
    func groupNeedsFreshChain(at gIdx: Int) -> Bool {
        guard let myCard else { return false }
        let g = state.groups[gIdx]
        return !g.pendingInvitation && g.myCurrentDistributionId == nil
            && g.activeMembers.contains { $0.peerId == myCard.peerId }
    }

    private func holdGroupMessage(groupAt gIdx: Int, text: String, replyTo: Data?) -> Bool {
        let group = state.groups[gIdx]
        let held = (try? SQLiteStorage.shared?.heldMessages(scope: group.id)) ?? []
        guard held.count < Self.maxHeldMessagesPerScope,
              (try? SQLiteStorage.shared?.appendHeldMessage(scope: group.id, isGroup: true, text: text, replyTo: replyTo)) != nil
        else { return false }
        if held.isEmpty {
            appendGroupSystem(groupAt: gIdx, String(localized: "Waiting for a new secure session with the group. Your message will be sent as soon as it is ready.", comment: "System line shown inside a group conversation after a restore, when a message is held back until a new group key exists"))
            Storage.upsertGroup(state.groups[gIdx])
        }
        return true
    }

    /// Mint a NEW sender-key chain (new distribution id, signed rotate op) and
    /// distribute it, but only when at least one member has a pairwise session
    /// to carry it. Returns true when a chain exists afterwards.
    @discardableResult
    func renewGroupChainAfterRestore(groupId: Data) -> Bool {
        guard let gIdx = groupIndex(forId: groupId), let myCard else { return false }
        guard groupNeedsFreshChain(at: gIdx) else { return state.groups[gIdx].myCurrentDistributionId != nil }
        let reachable = state.groups[gIdx].activeMembers.contains { m in
            m.peerId != myCard.peerId
                && state.contacts.first(where: { $0.identityPub == m.peerId })?.sessionEstablished == true
        }
        guard reachable else { return false }
        rotateMyGroupChain(groupId: groupId)
        return groupIndex(forId: groupId).map { state.groups[$0].myCurrentDistributionId != nil } ?? false
    }

    /// Generate a fresh sender-key chain, broadcast a
    /// `RotateSenderKey` op + the new SKDM to every active member.
    /// Idempotent — a no-op if the local user isn't an active group
    /// member (e.g. they've been removed). Resets
    /// `mySkdmRecipients` so the bidirectional-SKDM hook re-ships to
    /// everyone.
    ///
    /// `signed: false` rotates WITHOUT a RotateSenderKey operation (the path a linked device takes). The mandatory
    /// rotation after a RemoveMember uses it: every remaining member rotates at the same moment, and if each signed
    /// an operation at epoch + 1 they all signed different operations for the same epoch. Every receiver then called
    /// the others' operations an equivocation, the operation chains forked for good, and later admin operations of
    /// one side never applied on the other (found by the Rust client core end to end test, stage 2). The new chain
    /// reaches the members through its SKDM, which is what installs it anyway.
    func rotateMyGroupChain(groupId: Data, signed: Bool = true) {
        guard let session, let myCard,
              let gIdx = groupIndex(forId: groupId)
        else { return }
        guard state.groups[gIdx].activeMembers.contains(where: { $0.peerId == myCard.peerId }) else {
            return
        }
        let newDist = UUID()
        guard let newSKDM = try? session.senderKeyDistributionCreate(distributionId: newDist) else {
            return
        }
        if myDeviceID != 1 || !signed {
            // A linked device rotates its own chain without a signed operation: the
            // operation chain has one writer per account for this (13.9), so two
            // devices of one account cannot fork it. The new SKDM goes to every
            // device of every member.
            state.groups[gIdx].myCurrentDistributionId = newDist
            state.groups[gIdx].memberDistributionIds[myCard.peerId] = newDist
            state.groups[gIdx].sentSinceRotation = 0
            state.groups[gIdx].lastRotatedAt = Date()
            state.groups[gIdx].mySkdmRecipients = []
            state.groups[gIdx].skdmDeviceRecipients = []
            persistSession()
            for member in state.groups[gIdx].activeMembers where member.peerId != myCard.peerId {
                broadcastSenderKeyDistribution(groupId: groupId, skdm: newSKDM, toPeer: member.peerId, session: session, groupAt: gIdx)
            }
            Storage.upsertGroup(state.groups[gIdx])
            return
        }
        let kind = GroupOpKind.rotateSenderKey(newDistributionId: newDist)
        guard let signedOp = signOp(
            session: session,
            groupId: groupId,
            epoch: state.groups[gIdx].currentEpoch + 1,
            parent: state.groups[gIdx].lastOpDigest,
            operatorIdentity: myCard.peerId,
            priorMemberSetRoot: state.groups[gIdx].memberSetRoot,
            kind: kind,
        ) else { return }
        var sx = ChatGroup.ApplySideEffects(localIdentityPub: myCard.peerId, localDevice: myDeviceID)
        if case .applied = state.groups[gIdx].apply(signedOp, sideEffects: &sx) {} else {
            return
        }
        // Update local sender-key state alongside the op apply.
        state.groups[gIdx].myCurrentDistributionId = newDist
        state.groups[gIdx].memberDistributionIds[myCard.peerId] = newDist
        state.groups[gIdx].sentSinceRotation = 0
        state.groups[gIdx].lastRotatedAt = Date()
        // Reset the "we shipped our SKDM" set — every active member
        // must re-receive the new SKDM.
        state.groups[gIdx].mySkdmRecipients = []
        persistSession()

        // Broadcast the op + the SKDM to every remaining member.
        guard let signedBytes = try? signedOp.encoded() else {
            Storage.upsertGroup(state.groups[gIdx])
            return
        }
        mirrorGroupOpToSiblings(signedBytes)
        for member in state.groups[gIdx].activeMembers
            where member.peerId != myCard.peerId {
            broadcastGroupOp(signedBytes, toPeer: member.peerId, session: session)
            broadcastSenderKeyDistribution(
                groupId: groupId,
                skdm: newSKDM,
                toPeer: member.peerId,
                session: session,
                groupAt: gIdx,
            )
        }
        Storage.upsertGroup(state.groups[gIdx])
    }

    /// Re-broadcast our CURRENT sender-key chain to every active
    /// member, regardless of whether `mySkdmRecipients` says we
    /// already shipped it. Recovery action when a peer's row is
    /// stuck on `.pendingSKDM` after our own join — it almost
    /// always means the original SKDM frame got dropped on the way
    /// (delivery-token depletion, app backgrounding mid-broadcast,
    /// dev-relay queue eviction). Differs from
    /// `rotateMyGroupChain` in that it does NOT mint a fresh
    /// chain — that would invalidate every peer's installed
    /// state. Idempotent and safe to call repeatedly.
    @discardableResult
    func resendMyKeys(groupId: Data) -> Bool {
        guard let session, let myCard,
              let gIdx = groupIndex(forId: groupId)
        else { return false }
        guard let myDist = state.groups[gIdx].myCurrentDistributionId else {
            // No chain to resend — user hasn't enrolled yet.
            return false
        }
        guard !state.groups[gIdx].pendingInvitation else { return false }
        let skdm: Data
        do {
            skdm = try session.senderKeyDistributionCreate(distributionId: myDist)
        } catch {
            pzLog("[pizzini.group] resendMyKeys \(short(groupId)): mint failed — \(error)")
            return false
        }
        persistSession()
        let recipients = state.groups[gIdx].activeMembers
            .map(\.peerId)
            .filter { $0 != myCard.peerId }
        // Wipe the "already shipped" set so every active member is
        // re-attempted regardless of prior success.
        state.groups[gIdx].mySkdmRecipients = []
        pzLog(
            "[pizzini.group] resendMyKeys \(short(groupId)):"
                + " re-broadcasting current SKDM (\(skdm.count) B)"
                + " to \(recipients.count) member(s)",
        )
        for recipient in recipients {
            broadcastSenderKeyDistribution(
                groupId: groupId,
                skdm: skdm,
                toPeer: recipient,
                session: session,
                groupAt: gIdx,
            )
        }
        Storage.upsertGroup(state.groups[gIdx])
        return true
    }

    private func shouldRotateBeforeSend(groupAt gIdx: Int) -> Bool {
        let g = state.groups[gIdx]
        if g.sentSinceRotation >= ChatGroup.rotationMessageThreshold { return true }
        if Date().timeIntervalSince(g.lastRotatedAt) >= ChatGroup.rotationTimeThreshold {
            return true
        }
        return false
    }

    // ─── Inbound handlers (called from ChatStore receive dispatch) ──

    /// Apply a signed `GroupOp`. Bootstraps a fresh `ChatGroup` from
    /// a `Create` op (with full trust-anchor checks — audit
    /// CRITICAL-1), otherwise calls into the apply state machine and
    /// fires the bidirectional-SKDM / mandatory-rotation post-apply
    /// hooks.
    func handleGroupOp(payload: Data, fromPeer sender: Data) {
        guard let session, let myCard, !readyRelays.isEmpty else { return }
        guard let op = GroupOp.decode(payload) else {
            diagLog("group", "groupOp ← \(short(sender)): malformed signed bytes")
            return
        }
        guard groupPQCheck(
            session: session, operatorIdentity: op.operatorIdentity, kind: .op, prefix: try? op.encodedPrefix(),
            version: op.version, block: op.pq, what: "groupOp",
        ) else { return }
        diagLog("group", "groupOp ← \(short(sender)): kind=\(opKindLabel(op.kind))"
            + " group=\(short(op.groupId)) epoch=\(op.epoch)"
            + " operator=\(short(op.operatorIdentity))")

        if case .create = op.kind {
            // Bootstrap path. Audit CRITICAL-1: the trust anchor for
            // a Create is "the operator is in our 1:1 contacts AND
            // the immediate sender is the operator" — anything else
            // and we'd be accepting groups from unverified
            // identities.
            guard sender == op.operatorIdentity else {
                diagLog("group", "Create REJECTED — sender \(short(sender))"
                    + " forwarding on behalf of \(short(op.operatorIdentity))"
                    + " (forwarding not allowed for Create)")
                return
            }
            // A group created on another device of our own account arrives mirrored
            // (13.9): its operator is us, not a contact.
            let fromOwnDevice = sender == myCard.peerId
            guard fromOwnDevice || state.contacts.contains(where: { $0.identityPub == op.operatorIdentity }) else {
                diagLog("group", "Create REJECTED — operator \(short(op.operatorIdentity))"
                    + " is not in our 1:1 contacts")
                return
            }
            if groupIndex(forId: op.groupId) != nil {
                diagLog("group", "Create for existing group \(short(op.groupId)) — ignoring")
                return
            }
            // Verify the signature before constructing — Create
            // bypasses the apply state machine's verification path.
            guard (try? op.verifySignature()) == true else {
                diagLog("group", "Create signature INVALID, dropping")
                return
            }
            // The Create payload must include US in the initial
            // member list — otherwise we have no business being
            // bootstrapped into the group.
            guard case let .create(_, initialMembers) = op.kind,
                  initialMembers.contains(where: { $0.peerId == myCard.peerId })
            else {
                diagLog("group", "Create REJECTED — local user not in initialMembers")
                return
            }
            if fromOwnDevice {
                adoptGroupCreatedOnSibling(op)
                return
            }
            guard let signedBytes = try? op.encoded(),
                  let group = ChatGroup.create(
                      fromCreate: op,
                      signedBytes: signedBytes,
                      localIdentityPub: myCard.peerId,
                  )
            else {
                diagLog("group", "Create REJECTED (structural) for group \(short(op.groupId))")
                return
            }
            state.groups.append(group)
            diagLog("group", "invitation received for \(short(op.groupId))"
                + " with \(group.members.count) member(s)"
                + " — awaiting user accept/decline")
            // Receive-side bootstrap is now an INVITATION. We don't
            // enrol our chain or broadcast SKDMs until the user taps
            // Join — `enrolMyChainOnFirstJoin` is fired from
            // `acceptGroupInvitation` instead. We DO leave the group
            // row in `state.groups` (with `pendingInvitation = true`)
            // so subsequent op/SKDM frames from the admin can apply
            // and install chains — accepting later then plugs into a
            // already-up-to-date snapshot.
            Storage.upsertGroup(group)
            return
        }

        guard let gIdx = groupIndex(forId: op.groupId) else {
            // Non-Create op for a group we don't have. Common case:
            // an AddMember-self op arrives slightly before the
            // GroupBootstrap that's supposed to set up our local
            // state. Drop silently — the bootstrap will arrive and
            // include this op's effects already (the snapshot
            // reflects post-AddMember state). For ops we genuinely
            // miss, slice 5 will own a per-group catch-up handshake.
            pzLog(
                "[pizzini.group] groupOp ← \(short(sender)):"
                    + " dropped (no local ChatGroup for \(short(op.groupId)))",
            )
            return
        }
        // Defensive: log if the op's operator isn't the sender.
        // Forwarding non-Create ops is legitimate (it's how AddMember
        // ops reach members who weren't added by us).
        if op.operatorIdentity != sender {
            pzLog(
                "[pizzini.group] groupOp ← \(short(sender)):"
                    + " forwarding on behalf of \(short(op.operatorIdentity))",
            )
        }
        var sx = ChatGroup.ApplySideEffects(localIdentityPub: myCard.peerId, localDevice: myDeviceID)
        let outcome = state.groups[gIdx].apply(op, sideEffects: &sx)

        switch outcome {
        case let .applied(epoch):
            pzLog(
                "[pizzini.group] groupOp ← \(short(sender)):"
                    + " APPLIED \(opKindLabel(op.kind)) at epoch \(epoch),"
                    + " group now has \(state.groups[gIdx].activeMembers.count) active member(s)",
            )
            applyPostMutationSideEffects(groupAt: gIdx, sideEffects: sx, session: session)
            if let reorg = sx.reorgEpoch {
                diagLog("group", "group fork decided at epoch \(reorg): \(sx.undoneOps.count) op(s) taken back")
                Storage.upsertGroup(state.groups[gIdx])
                reissueUndone(groupId: op.groupId, undone: sx.undoneOps)
            }
        case let .rejectedLostFork(epoch):
            // Not a warning: the author takes the op back when he sees the winner (13.3).
            diagLog("group", "groupOp lost the fork at epoch \(epoch)")
        case let .queued(epoch):
            pzLog(
                "[pizzini.group] groupOp ← \(short(sender)):"
                    + " queued (epoch \(epoch) > expected \(state.groups[gIdx].currentEpoch + 1))",
            )
        case .rejectedDuplicate:
            pzLog(
                "[pizzini.group] groupOp ← \(short(sender)):"
                    + " duplicate, ignored",
            )
        case let .rejectedEquivocation(epoch):
            pzLog(
                "[pizzini.group] groupOp ← \(short(sender)):"
                    + " EQUIVOCATION at epoch \(epoch)",
            )
            appendGroupSystem(
                groupAt: gIdx,
                String(localized: "Group integrity warning: someone signed two different versions of the same group action.", comment: "System line shown inside a group conversation as a security warning when a member signed conflicting versions of one group action"),
            )
        case .rejectedSignature:
            pzLog("[pizzini.group] groupOp ← \(short(sender)): signature rejected")
        case .rejectedAuthorization:
            pzLog("[pizzini.group] groupOp ← \(short(sender)): unauthorised operator")
        case let .rejectedMalformed(reason):
            pzLog("[pizzini.group] groupOp ← \(short(sender)): malformed — \(reason)")
        case let .rejectedMemberSetMismatch(local, claimed):
            // The operator signed an op witnessing a member
            // set that doesn't match our local view — surfaces as a
            // stronger warning than equivocation because the
            // signature itself verified, but the operator's reality
            // disagreed with ours. UI string is deliberately
            // similar to the equivocation copy so the user doesn't
            // need to learn two new vocab words.
            pzLog(
                "[pizzini.group] groupOp ← \(short(sender)):"
                    + " MEMBER SET MISMATCH at epoch \(op.epoch)"
                    + " (local=\(short(local)), claimed=\(short(claimed)))",
            )
            appendGroupSystem(
                groupAt: gIdx,
                String(localized: "Group integrity warning: a group action's member list didn't match what this device has. The action was rejected.", comment: "System line shown inside a group conversation as a security warning when a group action did not match the local member list"),
            )
        case let .rejectedPreJoinHistory(epoch):
            // The op is for an epoch before the local user joined this
            // group. A bootstrapped member has no equivocation cache
            // for pre-join epochs, so this op cannot be verified
            // either way — surface that honestly instead of letting it
            // pass as a silent duplicate. This is distinct from the
            // equivocation warning: it is not "we caught a fork," it
            // is "we genuinely cannot vouch for history before you
            // joined."
            pzLog(
                "[pizzini.group] groupOp ← \(short(sender)):"
                    + " pre-join history at epoch \(epoch) — cannot verify, dropped",
            )
            appendGroupSystem(
                groupAt: gIdx,
                String(localized: "Couldn't verify group history from before you joined this group. The action was ignored.", comment: "System line shown inside a group conversation when an action from before the local user joined could not be verified"),
            )
        }
        if let gNow = groupIndex(forId: op.groupId) { Storage.upsertGroup(state.groups[gNow]) }
        settleGroupRequests()
    }

    private func opKindLabel(_ kind: GroupOpKind) -> String {
        switch kind {
        case .create: "Create"
        case .addMember: "AddMember"
        case .removeMember: "RemoveMember"
        case .rename: "Rename"
        case .promoteAdmin: "PromoteAdmin"
        case .demoteAdmin: "DemoteAdmin"
        case .rotateSenderKey: "RotateSenderKey"
        }
    }

    /// Process a signed `GroupBootstrap` (0x09) inner envelope. This
    /// is how a newly-added member acquires local `ChatGroup` state
    /// when an `AddMember` op alone leaves them stranded (audit fix
    /// HIGH-7). Trust gate: same as Create — sender must be the
    /// operator AND the operator must be in our 1:1 contacts.
    /// Bootstrapped groups land with `pendingInvitation = true`; the
    /// local user must tap Join before the chain is enrolled.
    func handleGroupBootstrap(payload: Data, fromPeer sender: Data) {
        guard let myCard else { return }
        if let (_, rawBootstrap) = GroupEnvelope.decodeBootstrap(payload), let b = GroupBootstrap.decode(rawBootstrap) {
            guard let session, groupPQCheck(
                session: session, operatorIdentity: b.operatorIdentity, kind: .bootstrap, prefix: try? b.encodedPrefix(),
                version: b.version, block: b.pq, what: "bootstrap",
            ) else { return }
        }
        // A snapshot of a group we already hold is an admin resync (13.5), not an invitation.
        if let (heldId, _) = GroupEnvelope.decodeBootstrap(payload), let held = groupIndex(forId: heldId) {
            handleGroupResync(payload: payload, fromPeer: sender, groupAt: held)
            return
        }
        guard let parsed = GroupEnvelope.decodeBootstrap(payload) else {
            pzLog("[pizzini.group] bootstrap ← \(short(sender)): malformed body")
            return
        }
        let (envelopeGroupId, bootstrapBytes) = parsed
        guard let bootstrap = GroupBootstrap.decode(bootstrapBytes) else {
            pzLog("[pizzini.group] bootstrap ← \(short(sender)): malformed bootstrap blob")
            return
        }
        // Body's groupId-prefix MUST match the snapshot's own groupId
        // — defence against a relay corruption / accidental code mix-up.
        guard envelopeGroupId == bootstrap.groupId else {
            pzLog("[pizzini.group] bootstrap ← \(short(sender)): groupId prefix mismatch")
            return
        }
        // Trust anchor #1: forwarding is not allowed for bootstraps.
        // Trust anchor #2: the issuing operator must be in our 1:1
        // contacts.
        guard sender == bootstrap.operatorIdentity else {
            pzLog(
                "[pizzini.group] bootstrap ← \(short(sender)):"
                    + " rejected — sender \(short(sender)) forwarding on behalf of \(short(bootstrap.operatorIdentity))",
            )
            return
        }
        guard state.contacts.contains(where: { $0.identityPub == bootstrap.operatorIdentity }) else {
            pzLog(
                "[pizzini.group] bootstrap ← \(short(sender)):"
                    + " rejected — operator \(short(bootstrap.operatorIdentity)) not in 1:1 contacts",
            )
            return
        }
        guard (try? bootstrap.verifySignature()) == true else {
            pzLog("[pizzini.group] bootstrap ← \(short(sender)): signature INVALID")
            return
        }
        // Self-consistency: the admin's signed `members[]`
        // must hash to the `memberSetRoot` they also signed. A
        // mismatch means the admin shipped an internally
        // inconsistent snapshot — refuse to bootstrap from it.
        // The signature alone proves the bytes came from the
        // admin's key; this check proves the admin's claim about
        // their own state is at least self-consistent.
        guard bootstrap.verifyMemberSetRoot() else {
            pzLog(
                "[pizzini.group] bootstrap ← \(short(sender)):"
                    + " member-set root MISMATCH — refusing to bootstrap"
                    + " (groupId=\(short(bootstrap.groupId)))",
            )
            return
        }
        // The issuing operator must be an active admin in their own
        // snapshot — otherwise they had no business signing it.
        guard bootstrap.members.contains(where: {
            $0.peerId == bootstrap.operatorIdentity
                && $0.role == .admin && $0.status != .removed
        }) else {
            pzLog("[pizzini.group] bootstrap ← \(short(sender)): operator not an active admin in snapshot")
            return
        }
        // We must be in the snapshot's member list.
        guard bootstrap.members.contains(where: { $0.peerId == myCard.peerId }) else {
            pzLog("[pizzini.group] bootstrap ← \(short(sender)): local user not in snapshot")
            return
        }
        // If we already have the group, this is a no-op. Future-work:
        // diff the snapshot against local state and surface
        // discrepancies; for now we trust our existing op-chain
        // state.
        guard let group = bootstrap.intoChatGroup(localIdentityPub: myCard.peerId) else {
            pzLog("[pizzini.group] bootstrap ← \(short(sender)): structural rejection")
            return
        }
        state.groups.append(group)
        pzLog(
            "[pizzini.group] bootstrap ← \(short(sender)):"
                + " invitation received for \(short(bootstrap.groupId))"
                + " at epoch \(bootstrap.currentEpoch)"
                + " with \(group.members.count) member(s) — awaiting user accept/decline",
        )
        // Same flow as handleGroupOp Create: do NOT enrol our chain
        // or broadcast SKDMs until the user taps Join. Subsequent
        // op/SKDM frames apply against the pending group; on
        // acceptance the host calls `enrolMyChainOnFirstJoin`.
        Storage.upsertGroup(group)
    }

    /// F-GRP-05: a `(sender, distribution_id)` pair must map to at most
    /// one local group. The per-group binding gate that defeats the
    /// F-GRP-01 splice relies on each `(sender, group)` using a distinct
    /// distribution-id — which honest clients guarantee (a fresh `UUID()`
    /// per group/rotation). So a distribution-id already bound to
    /// `sender` in a group OTHER than `targetGroupId` is a deliberate
    /// cross-group reuse; refusing it keeps a reused id renderable in at
    /// most one group, closing the splice-via-id-reuse path.
    nonisolated static func distributionIdCollidesAcrossGroups(
        _ groups: [ChatGroup],
        targetGroupId: Data,
        sender: Data,
        dist: UUID,
    ) -> Bool {
        groups.contains {
            guard $0.id != targetGroupId else { return false }
            // Current OR recently-superseded binding in another group:
            // `acceptsDistId` admits historical dist-ids at decrypt time,
            // so a dist-id bound to this sender ANYWHERE else — even as a
            // retired chain in another group's history — must count as a
            // collision, else it can be spliced across groups (the
            // F-GRP-05 history gap).
            return $0.memberDistributionIds[sender] == dist
                || ($0.deviceDistributionIds[sender]?.values.contains(dist) ?? false)
                || ($0.previousMemberDistributionIds[sender]?.contains(dist) ?? false)
        }
    }

    /// Process a peer's incoming `groupKeyDistribution` (0x07) inner
    /// envelope. Audit fix CRITICAL-3: only install the chain if we
    /// have a local `ChatGroup` for the named groupId AND the sender
    /// is an active member of that group. Otherwise drop silently —
    /// installing chains for arbitrary groupId/sender pairs widens
    /// the libsignal store and lets non-members pre-position chains
    /// for the message-injection attack documented in CRITICAL-2.
    func handleGroupKeyDistribution(payload: Data, fromPeer sender: Data) {
        guard let session, !readyRelays.isEmpty else { return }
        guard let parsed = GroupEnvelope.decodeKeyDistribution(payload) else {
            pzLog("[pizzini.group] SKDM ← \(short(sender)): malformed body")
            return
        }
        let (groupId, skdm) = parsed
        guard let gIdx = groupIndex(forId: groupId) else {
            pzLog(
                "[pizzini.group] SKDM ← \(short(sender)):"
                    + " dropped — no local ChatGroup for \(short(groupId))"
                    + " (CRITICAL-3 gate)",
            )
            return
        }
        guard state.groups[gIdx].members.contains(where: {
            $0.peerId == sender && $0.status != .removed
        }) else {
            pzLog(
                "[pizzini.group] SKDM ← \(short(sender)):"
                    + " dropped — sender is not an active member of \(short(groupId))"
                    + " (CRITICAL-3 gate)",
            )
            return
        }
        pzLog(
            "[pizzini.group] SKDM ← \(short(sender)):"
                + " group=\(short(groupId)) bytes=\(skdm.count)",
        )
        let dist: UUID
        do {
            dist = try session.senderKeyDistributionProcess(
                senderIdentity: sender,
                senderDevice: inboundDevice,
                skdm: skdm,
            )
        } catch {
            pzLog(
                "[pizzini.group] SKDM ← \(short(sender)):"
                    + " install FAILED for \(short(groupId)) — \(error)",
            )
            return
        }
        persistSession()
        // F-GRP-05: refuse a distribution-id already bound to this sender
        // in a different local group. Honest clients never reuse an id
        // across groups, so this only fires on a malicious member trying
        // to make one chain renderable in two transcripts (the F-GRP-01
        // splice, resurfaced via id reuse).
        if Self.distributionIdCollidesAcrossGroups(
            state.groups, targetGroupId: groupId, sender: sender, dist: dist
        ) {
            pzLog(
                "[pizzini.group] SKDM ← \(short(sender)):"
                    + " REJECTED for \(short(groupId)) — distribution-id already"
                    + " bound to this sender in another group (F-GRP-05)",
            )
            return
        }
        // Install the new chain, preserving the superseded dist-id so a
        // sender-key message still in flight under the sender's PREVIOUS
        // chain (libsignal keeps old chains) isn't dropped by the binding
        // gate after this rotation. See `ChatGroup.acceptsDistId`.
        // A chain of a device other than 1 of the member has its own slot (13.9):
        // it must not replace the chain of device 1, which is still in use.
        state.groups[gIdx].setDeviceDistId(dist, for: sender, device: inboundDevice)
        // Mark the sender as .active now that we can decrypt them.
        if let mIdx = state.groups[gIdx].members.firstIndex(where: {
            $0.peerId == sender && $0.status == .pendingSKDM
        }) {
            state.groups[gIdx].members[mIdx].status = .active
            pzLog(
                "[pizzini.group] SKDM ← \(short(sender)):"
                    + " installed, member flipped to .active in \(short(groupId))",
            )
        }
        // Reciprocal SKDM exchange (audit HIGH-2): if we are an
        // active member of this group, ensure the sender has our
        // current SKDM so they can decrypt our messages too.
        let mySxStub = ChatGroup.ApplySideEffects(localIdentityPub: myCard?.peerId, localDevice: myDeviceID)
        applyPostMutationSideEffects(groupAt: gIdx, sideEffects: mySxStub, session: session)
        // A device other than 1 of the sender announced a chain: it has none of ours
        // yet, whatever we sent to the member before it existed.
        if inboundDevice != 1 {
            ensureMySKDMReachesDevice(groupAt: gIdx, peer: sender, device: inboundDevice, session: session)
        }
        Storage.upsertGroup(state.groups[gIdx])
    }

    /// Our current chain to ONE device of a member (a device other than 1 that
    /// has just announced its own chain). Once per device and chain.
    private func ensureMySKDMReachesDevice(groupAt gIdx: Int, peer: Data, device: UInt8, session: Session) {
        guard !state.groups[gIdx].pendingInvitation,
              let myDist = state.groups[gIdx].myCurrentDistributionId,
              let cIdx = state.contacts.firstIndex(where: { $0.identityPub == peer }),
              state.groups[gIdx].skdmDeviceRecipients.insert(.init(peer: peer, device: device)).inserted,
              let skdm = try? session.senderKeyDistributionCreate(distributionId: myDist)
        else { return }
        persistSession()
        var inner = Data([RelayClient.InnerEnvelopeKind.groupKeyDistribution.rawValue])
        inner.append(GroupEnvelope.encodeKeyDistribution(groupId: state.groups[gIdx].id, skdm: skdm))
        sendToDevice(identity: peer, device: device, plaintext: inner, messageId: ChatStore.makeGroupMessageId(), ttl: state.contacts[cIdx].ttlSeconds)
    }

    /// A signed operation we made, for our other devices (they apply it like any member does).
    @MainActor
    func mirrorGroupOpToSiblings(_ signedBytes: Data) {
        var inner = Data([RelayClient.InnerEnvelopeKind.groupOp.rawValue])
        inner.append(signedBytes)
        mirrorToSiblings(inner: inner)
    }

    /// The `Create` operation of a group that another device of OUR account made
    /// (the caller has checked that it came from one). No invitation: this
    /// account is the creator, so the group is joined at once, and this device
    /// gets a sender-key chain of its own and sends it to the members.
    @discardableResult
    func adoptGroupCreatedOnSibling(_ op: GroupOp) -> Bool {
        guard let session, let myCard, op.operatorIdentity == myCard.peerId,
              groupIndex(forId: op.groupId) == nil,
              (try? op.verifySignature()) == true,
              case let .create(_, initialMembers) = op.kind,
              initialMembers.contains(where: { $0.peerId == myCard.peerId }),
              let signedBytes = try? op.encoded(),
              var group = ChatGroup.create(fromCreate: op, signedBytes: signedBytes, localIdentityPub: myCard.peerId)
        else {
            diagLog("group", "Create from another device of this account REJECTED")
            return false
        }
        group.pendingInvitation = false
        state.groups.append(group)
        Storage.upsertGroup(group)
        if let gIdx = groupIndex(forId: group.id) {
            enrolMyChainOnFirstJoin(groupAt: gIdx, session: session)
            Storage.upsertGroup(state.groups[gIdx])
        }
        diagLog("group", "group \(short(op.groupId)) created on another device of this account")
        settleGroupRequests()
        return true
    }

    /// A group operation another device of our own account made.
    @MainActor
    func handleSiblingGroupEnvelope(kind: RelayClient.InnerEnvelopeKind, payload: Data) {
        guard kind == .groupOp, let own = myIdentityPublicCached else { return }
        handleGroupOp(payload: payload, fromPeer: own)
    }

    /// Decrypt a `groupChat` (0x06) inner envelope and append to the
    /// group log. Audit fix CRITICAL-2: only accept messages from
    /// active members of the named group. Decryption bytes from a
    /// non-member are dropped — without this gate, any 1:1-paired
    /// peer who has previously installed a chain with us could
    /// inject content into any group log they know the ID of.
    func handleGroupChat(payload: Data, fromPeer sender: Data, pairwiseMessageId: Data) {
        guard let received = receiveGroupSenderKeyPayload(payload: payload, fromPeer: sender, label: "groupChat") else { return }
        let (gIdx, groupId, ciphertext, plaintext) = (received.gIdx, received.groupId, received.ciphertext, received.plaintext)
        let text = String(data: plaintext, encoding: .utf8)
            ?? "<\(plaintext.count) non-utf8 bytes>"
        appendReceivedGroupText(
            groupAt: gIdx, groupId: groupId, sender: sender, text: text,
            ciphertext: ciphertext, pairwiseMessageId: pairwiseMessageId, replyTo: nil,
        )
    }

    /// Decrypt a `groupAction` (0x11) envelope and apply it. Same trust
    /// ladder as `groupChat` (membership, distribution-id binding,
    /// pending invitation); authorship of every action is the
    /// sender-key sender, which libsignal binds to the pairwise
    /// authenticated peer.
    func handleGroupAction(payload: Data, fromPeer sender: Data, pairwiseMessageId: Data) {
        guard let received = receiveGroupSenderKeyPayload(payload: payload, fromPeer: sender, label: "groupAction") else { return }
        let action: MessageAction
        let sentAtMs: UInt64
        do {
            (action, sentAtMs) = try MessageActionCodec.decodeGroupPlaintextStamped(received.plaintext)
        } catch {
            pzLog("[pizzini.group] groupAction ← \(short(sender)): undecodable (\(error)), ignored")
            return
        }
        applyGroupAction(
            action, groupAt: received.gIdx, sender: sender,
            ciphertext: received.ciphertext, pairwiseMessageId: pairwiseMessageId,
            sentAtMs: sentAtMs,
        )
    }

    /// Shared receive ladder for `groupChat` and `groupAction`: parse,
    /// membership gate, cross-group binding gate, pending-invitation
    /// gate, decrypt, persist the advanced chain. Returns nil when the
    /// message must not be rendered.
    private func receiveGroupSenderKeyPayload(
        payload: Data,
        fromPeer sender: Data,
        label: String,
    ) -> (gIdx: Int, groupId: Data, ciphertext: Data, plaintext: Data)? {
        guard let session else { return nil }
        guard let parsed = GroupEnvelope.decodeGroupChat(payload) else {
            pzLog("[pizzini.group] \(label) ← \(short(sender)): malformed body")
            return nil
        }
        let (groupId, ciphertext) = parsed
        guard let gIdx = groupIndex(forId: groupId) else {
            pzLog(
                "[pizzini.group] \(label) ← \(short(sender)):"
                    + " unknown group \(short(groupId)), dropping",
            )
            return nil
        }
        // CRITICAL-2 membership gate.
        guard state.groups[gIdx].members.contains(where: {
            $0.peerId == sender && $0.status != .removed
        }) else {
            pzLog(
                "[pizzini.group] \(label) ← \(short(sender)) for \(short(groupId)):"
                    + " DROPPED — sender is not an active member",
            )
            return nil
        }
        // Cross-group binding gate. `groupId` above is only a routing
        // hint — `groupDecrypt` resolves the chain by the
        // `distribution_id` in the ciphertext header, so a member who
        // shares two groups with us could wrap a ciphertext from
        // group G2 in a `groupChat` envelope labelled G1 and we would
        // decrypt-and-render it into G1's transcript. Reject any
        // ciphertext whose header `distribution_id` is not the one we
        // recorded for THIS sender in THIS group. nil on either side
        // (unparseable header, or no SKDM recorded for the sender in
        // this group) is also a reject — fail-closed. A
        // `SenderKeyMessage` produced for group G can only ever be
        // decrypted-and-rendered in group G.
        guard let ctDistId = GroupEnvelope.distributionId(fromSenderKeyMessage: ciphertext),
              state.groups[gIdx].acceptsDistId(ctDistId, from: sender),
              // Reject a dist-id also bound to this sender in a DIFFERENT
              // group (current or history) — the cross-group splice the
              // history relaxation could otherwise re-open past F-GRP-05.
              !Self.distributionIdCollidesAcrossGroups(
                  state.groups, targetGroupId: groupId, sender: sender, dist: ctDistId,
              ) else {
            pzLog(
                "[pizzini.group] \(label) ← \(short(sender)) for \(short(groupId)):"
                    + " DROPPED — sender-key distribution-id does not match this group"
                    + " (cross-group splice attempt or no SKDM for this group)",
            )
            return nil
        }
        // Nothing from a group the user has not accepted is decrypted: no plaintext is shown for it
        // (accepting later does not surface a backlog), and decrypting only to throw the result away would
        // let any contact who invites us drive the sender-key chain and a database write per message.
        // Skipping is safe for later messages: libsignal winds a chain forward by itself (up to its
        // forward-jump limit, far above what an honest chain carries between rotations), and the key
        // distribution that starts a chain is installed independently of this gate.
        if state.groups[gIdx].pendingInvitation {
            return nil
        }
        let plaintext: Data
        do {
            plaintext = try session.groupDecrypt(senderIdentity: sender, senderDevice: inboundDevice, ciphertext: ciphertext)
        } catch {
            diagLog("group", "\(label) ← \(short(sender)) for \(short(groupId)):"
                + " DECRYPT FAILED — \(error). Likely cause: SKDM never arrived from this sender.")
            surfaceUndecryptable(groupAt: gIdx, sender: sender, error: error)
            return nil
        }
        pzLog(
            "[pizzini.group] \(label) ← \(short(sender)) for \(short(groupId)):"
                + " decrypted \(plaintext.count) B",
        )
        persistSession()
        // The chain is advanced either way; a plaintext without a chain head is not shown.
        guard let shown = acceptGroupHead(plaintext, groupAt: gIdx, sender: sender, label: label) else { return nil }
        return (gIdx, groupId, ciphertext, shown)
    }

    /// Append a received group text (plain or reply) to the log.
    func appendReceivedGroupText(
        groupAt gIdx: Int,
        groupId: Data,
        sender: Data,
        text: String,
        ciphertext: Data,
        pairwiseMessageId: Data,
        replyTo: Data?,
    ) {
        // Render-time member-name resolution (audit MEDIUM-7): store
        // the sender's peerId on the row so `GroupChatView` resolves
        // the display name dynamically (rename of a 1:1 contact
        // propagates to every historical row immediately).
        // The pairwise sealed-sender messageId rides along too so
        // `markGroupRead` can later emit a 0x04 readReceipt covering
        // this row — same shape as 1:1 read receipts, scoped to the
        // sender's pairwise channel.
        let refId = MessageActionCodec.groupReferenceId(
            groupId: groupId, senderIdentity: sender, senderKeyMessage: ciphertext,
        )
        // A retransmission of a message its sender deleted for everyone
        // must not bring it back.
        if isTombstoned(scope: groupId, refs: [refId], author: sender) {
            pzLog("[pizzini.group] dropped a retransmission of a deleted message from \(short(sender))")
            return
        }
        let row = PersistedMessage(
            side: .peer,
            text: text,
            kind: .whisper,
            bytes: ciphertext.count,
            messageId: pairwiseMessageId,
            senderPeerId: sender,
            replyTo: replyTo,
            refId: refId,
        )
        state.groups[gIdx].log.append(row)
        state.groups[gIdx].lastMessageAt = Date()
        Storage.appendGroupMessage(groupId: state.groups[gIdx].id, row)
        Storage.upsertGroup(state.groups[gIdx])
        // An edit or delete that overtook this message is applied now.
        applyPendingActions(forNewRowId: row.id, groupAt: gIdx)
        // Same deterministic mark-read shortcut as 1:1: if the user
        // is provably in this group, fire `markGroupRead`
        // synchronously instead of relying on SwiftUI's
        // `.onChange(of: group.log.count)` propagation in
        // `GroupChatView`. Removes the receipt-drop race during a
        // relay-state flap.
        if activeSurface == .group(groupId: groupId) {
            markGroupRead(groupID: groupId)
        }
        maybeFireBackgroundHaptic(forIncoming: .group(groupId: groupId))
    }

    // ─── Utilities ──────────────────────────────────────────────────

    func groupIndex(forId groupId: Data) -> Int? {
        state.groups.firstIndex(where: { $0.id == groupId })
    }

    /// Resolve a member's display name with the local user's
    /// preferred labelling, NOT the name baked into the original
    /// `GroupOp` payload.
    ///
    /// 1. If `peerId == my own identity-pub` → `"you"`.
    /// 2. Else if `peerId` is in our 1:1 contacts → that contact's
    ///    `displayName` (so renames in the contacts list propagate
    ///    to every group view automatically).
    /// 3. Else fall back to whatever name the op carried, then the
    ///    4-byte fingerprint shorthand if that is empty.
    ///
    /// All group-rendering surfaces (`GroupChatView`,
    /// `GroupSettingsView`, `GroupRow`, the inbound `groupChat`
    /// system-row prefix) route through this so a single edit to a
    /// 1:1 contact's name updates everywhere.
    func memberDisplayName(_ peerId: Data, in group: ChatGroup) -> String {
        if let myCard, peerId == myCard.peerId { return "you" }
        if let contact = state.contacts.first(where: { $0.identityPub == peerId }) {
            return contact.displayName
        }
        if let baked = group.members.first(where: { $0.peerId == peerId })?.displayName,
           !baked.isEmpty {
            return baked
        }
        return short(peerId)
    }

    private func enrolMyChainOnFirstJoin(
        groupAt gIdx: Int,
        session: Session,
    ) {
        guard let myCard else { return }
        // Idempotent — only enrol if we haven't already.
        if state.groups[gIdx].myCurrentDistributionId != nil {
            pzLog("[pizzini.group] enrol \(short(state.groups[gIdx].id)): already enrolled, skipping")
            return
        }
        let groupId = state.groups[gIdx].id
        let dist = UUID()
        let skdm: Data
        do {
            skdm = try session.senderKeyDistributionCreate(distributionId: dist)
        } catch {
            pzLog("[pizzini.group] enrol \(short(groupId)): SKDM mint failed — \(error)")
            return
        }
        state.groups[gIdx].myCurrentDistributionId = dist
        state.groups[gIdx].memberDistributionIds[myCard.peerId] = dist
        if let idx = state.groups[gIdx].members.firstIndex(where: { $0.peerId == myCard.peerId }) {
            state.groups[gIdx].members[idx].status = .active
        }
        // Fresh chain → no recipients yet.
        state.groups[gIdx].mySkdmRecipients = []
        persistSession()
        let recipients = state.groups[gIdx].activeMembers
            .filter { $0.peerId != myCard.peerId }
        pzLog(
            "[pizzini.group] enrol \(short(groupId)): minted dist, broadcasting SKDM (\(skdm.count) B)"
                + " to \(recipients.count) member(s): "
                + recipients.map { short($0.peerId) }.joined(separator: ", "),
        )
        for member in recipients {
            broadcastSenderKeyDistribution(
                groupId: groupId,
                skdm: skdm,
                toPeer: member.peerId,
                session: session,
                groupAt: gIdx,
            )
        }
    }

    /// Post-apply hook: ship our SKDM to any new active members and
    /// fire a self-rotation if the apply requested one. Coalesces
    /// requests across queue-drained cascades — calling this once
    /// per outer apply call is correct even when many ops drained.
    func applyPostMutationSideEffects(
        groupAt gIdx: Int,
        sideEffects sx: ChatGroup.ApplySideEffects,
        session: Session,
    ) {
        // Self-chain clear (we got removed).
        if sx.requestSelfChainClear {
            state.groups[gIdx].myCurrentDistributionId = nil
            state.groups[gIdx].mySkdmRecipients = []
            state.groups[gIdx].sentSinceRotation = 0
            // libsignal's store keeps our chain — no FFI to forget
            // it. Cosmetic; we won't use it again because
            // sendGroupMessage gates on activeMember-self.
            //
            // If a same-drain re-add brought us back as an
            // active member (admin removed-then-added in quick
            // succession), don't return early — fall through to the
            // SKDM hook below, which will mint a fresh chain via
            // `enrolMyChainOnFirstJoin`-equivalent logic when it
            // sees `myCurrentDistributionId == nil` AND we're
            // active again.
            if let myCard,
               state.groups[gIdx].activeMembers.contains(where: { $0.peerId == myCard.peerId }) {
                // Re-mint a fresh chain id; the SKDM broadcast hook
                // below ships it to all other active members.
                let freshDistribution = UUID()
                state.groups[gIdx].myCurrentDistributionId = freshDistribution
                state.groups[gIdx].lastRotatedAt = Date()
                // Fall through to ensureMySKDMReachesActiveMembers.
            } else {
                return
            }
        }
        // Pending invitations don't enrol or broadcast anything
        // until the user taps Join — silently skip the SKDM /
        // rotation hooks. The state machine still applies the op
        // (so the snapshot stays in sync with the admin's view of
        // the group); we just don't act on it crypto-wise.
        if state.groups[gIdx].pendingInvitation {
            return
        }
        // Mandatory rotation on member-remove (HIGH-1).
        if sx.requestSelfRotation {
            let groupId = state.groups[gIdx].id
            rotateMyGroupChain(groupId: groupId, signed: false)
            // rotateMyGroupChain handles its own SKDM broadcast + set
            // population, so we don't double-broadcast below.
            return
        }
        // Bidirectional SKDM (HIGH-2).
        ensureMySKDMReachesActiveMembers(groupAt: gIdx, session: session)
        // Surface a visible system row when an admin
        // added a peer who is NOT in our 1:1 contacts. The
        // cryptographic state of the group accepts the new member
        // (per the group's transitive-trust design), but the user
        // deserves an explicit "you have not personally verified
        // this identity" signal in-chat — Group Settings hides it
        // behind a tap. The system row dedups against our own
        // additions and against repeats from the same op replay.
        for peer in sx.newActiveMembers {
            let isOneOnOneContact = state.contacts.contains { $0.identityPub == peer }
            guard !isOneOnOneContact else { continue }
            let name = memberDisplayName(peer, in: state.groups[gIdx])
            let body = String(localized: "\(name) was added to this group. You have not personally verified their identity yet — only the admin who added them has.", comment: "System line shown inside a group conversation as a warning when an admin added a person the local user has not verified. The placeholder is the member name")
            // Dedup: don't repaint the same warning if the previous
            // log row is already this exact message.
            if let last = state.groups[gIdx].log.last,
               last.kind == .system,
               last.text == body {
                continue
            }
            appendGroupSystem(groupAt: gIdx, body)
        }
    }

    /// For every active member who isn't us and isn't yet in
    /// `mySkdmRecipients`, ship our current SKDM. Builds the SKDM
    /// once, broadcasts, and updates the recipients set. No-op when
    /// we have no chain (haven't enrolled yet) or no active members
    /// to ship to.
    private func ensureMySKDMReachesActiveMembers(
        groupAt gIdx: Int,
        session: Session,
    ) {
        guard let myCard else { return }
        guard let myDist = state.groups[gIdx].myCurrentDistributionId else { return }
        let groupId = state.groups[gIdx].id
        let needs: [Data] = state.groups[gIdx].activeMembers
            .map(\.peerId)
            .filter { $0 != myCard.peerId && !state.groups[gIdx].mySkdmRecipients.contains($0) }
        guard !needs.isEmpty else { return }

        let skdm: Data
        do {
            skdm = try session.senderKeyDistributionCreate(distributionId: myDist)
        } catch {
            pzLog(
                "[pizzini.group] reciprocal SKDM \(short(groupId)):"
                    + " SKDM mint failed — \(error)",
            )
            return
        }
        persistSession()
        for peer in needs {
            broadcastSenderKeyDistribution(
                groupId: groupId,
                skdm: skdm,
                toPeer: peer,
                session: session,
                groupAt: gIdx,
            )
        }
    }

    /// Build + sign a new GroupOp.
    ///
    /// `priorMemberSetRoot` is the canonical hash of the
    /// member set the operator believed to be current at signing
    /// time. Callers in steady state pass `group.memberSetRoot`;
    /// the Create path passes `ChatGroup.memberSetRoot(of: [])`
    /// (no prior members existed). Receivers verify this against
    /// their own local view in `GroupApply` — see
    /// `rejectedMemberSetMismatch`.
    func signOp(
        session: Session,
        groupId: Data,
        epoch: UInt64,
        parent: Data,
        operatorIdentity: Data,
        priorMemberSetRoot: Data,
        kind: GroupOpKind,
        version explicitVersion: UInt8? = nil,
    ) -> GroupOp? {
        let now = UInt64(Date().timeIntervalSince1970 * 1000)
        // A group on version 3 is signed with the post-quantum block or not at all (docs/PROTOCOL.md 13.10). The Create names its
        // version itself; every later operation follows the group.
        let version = explicitVersion ?? (state.groups.first(where: { $0.id == groupId })?.pq == true ? GroupOp.opVersionPQ : GroupOp.opVersion)
        let unsigned = GroupOp(
            groupId: groupId,
            epoch: epoch,
            parentDigest: parent,
            operatorIdentity: operatorIdentity,
            timestampMillis: now,
            priorMemberSetRoot: priorMemberSetRoot,
            kind: kind,
            signature: Data(repeating: 0, count: GroupOp.signatureSize),
            version: version,
        )
        guard let header = try? unsigned.encodedHeader(),
              let sig = try? session.identitySign(
                  header,
                  contextTag: Session.SignatureContext.groupOp,
              )
        else { return nil }
        let classical = GroupOp(
            groupId: unsigned.groupId,
            epoch: unsigned.epoch,
            parentDigest: unsigned.parentDigest,
            operatorIdentity: unsigned.operatorIdentity,
            timestampMillis: unsigned.timestampMillis,
            priorMemberSetRoot: unsigned.priorMemberSetRoot,
            kind: unsigned.kind,
            signature: sig,
            version: version,
        )
        guard version == GroupOp.opVersionPQ else { return classical }
        guard let prefix = try? classical.encodedPrefix(), let block = session.pqSignGroup(.op, prefix: prefix) else { return nil }
        return GroupOp(
            groupId: classical.groupId,
            epoch: classical.epoch,
            parentDigest: classical.parentDigest,
            operatorIdentity: classical.operatorIdentity,
            timestampMillis: classical.timestampMillis,
            priorMemberSetRoot: classical.priorMemberSetRoot,
            kind: classical.kind,
            signature: sig,
            version: version,
            pq: block,
        )
    }

    /// Sign a snapshot of the current group state. Returns nil if
    /// the encode/sign path fails (libsignal-state corruption).
    func signBootstrap(
        session: Session,
        group: ChatGroup,
        operatorIdentity: Data,
    ) -> GroupBootstrap? {
        let now = UInt64(Date().timeIntervalSince1970 * 1000)
        // Stamp the canonical member-set root in lockstep
        // with the `members` array. The joiner re-derives this
        // from the parsed members and rejects the snapshot if the
        // two disagree — see `GroupBootstrap.verifyMemberSetRoot`.
        let unsigned = GroupBootstrap(
            groupId: group.id,
            displayName: group.displayName,
            members: group.members,
            currentEpoch: group.currentEpoch,
            lastOpDigest: group.lastOpDigest,
            operatorIdentity: operatorIdentity,
            timestampMillis: now,
            memberSetRoot: group.memberSetRoot,
            signature: Data(repeating: 0, count: GroupOp.signatureSize),
            version: group.pq ? GroupBootstrap.bootstrapVersionPQ : GroupBootstrap.bootstrapVersion,
        )
        guard let header = try? unsigned.encodedHeader(),
              let sig = try? session.identitySign(
                  header,
                  contextTag: Session.SignatureContext.groupBootstrap,
              )
        else { return nil }
        let classical = GroupBootstrap(
            groupId: unsigned.groupId,
            displayName: unsigned.displayName,
            members: unsigned.members,
            currentEpoch: unsigned.currentEpoch,
            lastOpDigest: unsigned.lastOpDigest,
            operatorIdentity: unsigned.operatorIdentity,
            timestampMillis: unsigned.timestampMillis,
            memberSetRoot: unsigned.memberSetRoot,
            signature: sig,
            version: unsigned.version,
        )
        guard group.pq else { return classical }
        guard let prefix = try? classical.encodedPrefix(), let block = session.pqSignGroup(.bootstrap, prefix: prefix) else { return nil }
        return GroupBootstrap(
            groupId: classical.groupId,
            displayName: classical.displayName,
            members: classical.members,
            currentEpoch: classical.currentEpoch,
            lastOpDigest: classical.lastOpDigest,
            operatorIdentity: classical.operatorIdentity,
            timestampMillis: classical.timestampMillis,
            memberSetRoot: classical.memberSetRoot,
            signature: sig,
            version: classical.version,
            pq: block,
        )
    }

    /// The post-quantum half of a version 3 group object, checked before anything else is done with it (docs/PROTOCOL.md 11.12):
    /// both signatures verify and the device key is the one the operator's attestation names for device 1. A version 2 object
    /// passes (whether its group may take it is the group's rule). What cannot be checked yet (no certificate or attestation of
    /// the operator) is dropped like a forgery: a member that missed it is healed by the next snapshot.
    func groupPQCheck(session: Session, operatorIdentity: Data, kind: Session.PQGroupObject, prefix: Data?, version: UInt8, block: Data?, what: String) -> Bool {
        guard version == GroupOp.opVersionPQ else { return true }
        guard let prefix, let block else {
            diagLog("group", "\(what): version 3 without its post-quantum block dropped")
            return false
        }
        switch session.pqVerifyGroup(operatorIdentity: operatorIdentity, kind: kind, prefix: prefix, block: block) {
        case .valid:
            return true
        case .needMaterial:
            diagLog("group", "\(what): no certificate or attestation of its operator to check the post-quantum signature, dropped")
            return false
        case .invalid:
            diagLog("group", "\(what): post-quantum signature invalid, dropped")
            return false
        }
    }

    private func broadcastGroupOp(
        _ signedBytes: Data,
        toPeer recipient: Data,
        session: Session,
    ) {
        guard contactIndex(forIdentity: recipient) != nil else {
            diagLog("group", "groupOp → \(short(recipient)): NO CONTACT (1:1 unpaired)")
            return
        }
        var inner = Data([RelayClient.InnerEnvelopeKind.groupOp.rawValue])
        inner.append(signedBytes)
        let result = sendHousekeepingAll(toPeer: recipient, inner: inner)
        diagLog("group", "groupOp → \(short(recipient)): \(result)")
    }

    /// Broadcast our SKDM for `groupId` to one peer and record it in
    /// `mySkdmRecipients` on success so the bidirectional-SKDM hook
    /// doesn't re-send. `groupAt` is the array index of the group; we
    /// pass it explicitly to avoid an extra `firstIndex` lookup.
    private func broadcastSenderKeyDistribution(
        groupId: Data,
        skdm: Data,
        toPeer recipient: Data,
        session: Session,
        groupAt gIdx: Int,
    ) {
        guard contactIndex(forIdentity: recipient) != nil else {
            diagLog("group", "SKDM \(short(groupId)) → \(short(recipient)):"
                + " NO CONTACT (1:1 unpaired) — recipient cannot decrypt our messages")
            return
        }
        var inner = Data([RelayClient.InnerEnvelopeKind.groupKeyDistribution.rawValue])
        inner.append(GroupEnvelope.encodeKeyDistribution(groupId: groupId, skdm: skdm))
        let result = sendHousekeepingAll(toPeer: recipient, inner: inner)
        // Sent or kept in the backlog counts as shipped: the bidirectional hook does not
        // fire again for this peer until the next rotation, the backlog delivers it.
        if result != .dropped { state.groups[gIdx].mySkdmRecipients.insert(recipient) }
        diagLog("group", "SKDM \(short(groupId)) → \(short(recipient)): \(result)")
    }

    func broadcastGroupBootstrap(
        bootstrap: GroupBootstrap,
        toPeer recipient: Data,
        session: Session,
    ) {
        guard let bytes = try? bootstrap.encoded() else {
            pzLog("[pizzini.group] bootstrap → \(short(recipient)): encode failed")
            return
        }
        guard contactIndex(forIdentity: recipient) != nil else {
            pzLog("[pizzini.group] bootstrap → \(short(recipient)): no contact")
            return
        }
        var inner = Data([RelayClient.InnerEnvelopeKind.groupBootstrap.rawValue])
        inner.append(GroupEnvelope.encodeBootstrap(groupId: bootstrap.groupId, bootstrapBytes: bytes))
        let result = sendHousekeepingAll(toPeer: recipient, inner: inner)
        pzLog("[pizzini.group] bootstrap → \(short(recipient)): \(result)")
    }

    /// Maps the technical rejection reasons of `ChatGroup.apply` that a
    /// user can realistically hit to localized sentences. Unknown reasons
    /// are shown as they are (they are diagnostic text).
    static func localizedGroupRejection(_ reason: String) -> String {
        switch reason {
        case "cannot remove the last admin":
            return String(localized: "cannot remove the last admin", comment: "Reason fragment inside a group system line. Appears after a colon, for example Couldn't remove this member: the last admin cannot be removed.")
        case "cannot demote the last admin":
            return String(localized: "cannot demote the last admin", comment: "Reason fragment inside a group system line. Appears after a colon, for example Couldn't change this member's role: the last admin cannot be demoted.")
        case "group at member cap":
            return String(localized: "group at member cap", comment: "Reason fragment inside a group system line. Appears after a colon")
        case "member already active in group":
            return String(localized: "member already active in group", comment: "Reason fragment inside a group system line. Appears after a colon")
        case "member not in group", "target not in group":
            return String(localized: "member not in group", comment: "Reason fragment inside a group system line. Appears after a colon")
        default:
            return reason
        }
    }

    func appendGroupSystem(groupAt gIdx: Int, _ text: String) {
        let row = PersistedMessage(side: .me, text: text, kind: .system, bytes: 0)
        state.groups[gIdx].log.append(row)
        // Persist the new system row directly to SQLCipher. Callers
        // are still expected to call `Storage.upsertGroup` (typically
        // via `persistGroupSlice`) afterwards to flush any group-row
        // field changes (lastMessageAt, etc.) that accompany the
        // system row.
        Storage.appendGroupMessage(groupId: state.groups[gIdx].id, row)
    }

    /// `groupId`-keyed variant for call sites that hop back from a
    /// background queue and don't have the array index in hand.
    /// Silent no-op if the group has been removed since the hop —
    /// e.g. the user tapped Leave during the off-main strip pass.
    fileprivate func appendGroupSystem(groupId: Data, text: String) {
        guard let gIdx = groupIndex(forId: groupId) else { return }
        appendGroupSystem(groupAt: gIdx, text)
        Storage.upsertGroup(state.groups[gIdx])
    }

    /// Surface an in-chat system row when `groupDecrypt` fails so the
    /// user knows a peer's message arrived but couldn't be read —
    /// previously this was NSLog-only and the message just vanished.
    /// Most common root cause is that the sender's SKDM never reached
    /// us (delivery-token depletion, app backgrounded mid-broadcast,
    /// dev-relay queue eviction); the recovery action is the
    /// "Resend my keys" button on the *sender's* Group Settings.
    ///
    /// Dedups against the immediately-previous log row so a malicious
    /// peer (or a stuck SKDM that's failing on every retry) can't
    /// flood the log with system rows. After any other row interleaves
    /// — a successful decrypt from this or another member, an op
    /// apply system row — the next failure surfaces a fresh banner.
    private func surfaceUndecryptable(groupAt gIdx: Int, sender: Data, error: Error) {
        let name = memberDisplayName(sender, in: state.groups[gIdx])
        let body = String(localized: "Couldn't decrypt a message from \(name). They may need to tap 'Resend my key to members waiting' in Group Settings.", comment: "System line shown inside a group conversation when a message from a member could not be decrypted. The placeholder is the member name. The quoted button name must match the Resend my keys button in Group Settings")
        if let last = state.groups[gIdx].log.last,
           last.kind == .system,
           last.text == body {
            // Run-of-failures dedup. The chain still advances on
            // every undecryptable; we just don't repaint the same
            // banner.
            return
        }
        appendGroupSystem(groupAt: gIdx, body)
        Storage.upsertGroup(state.groups[gIdx])
    }

    static func makeGroupMessageId() -> Data {
        var bytes = [UInt8](repeating: 0, count: 16)
        _ = SecRandomCopyBytes(kSecRandomDefault, 16, &bytes)
        return Data(bytes)
    }
}
