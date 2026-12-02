import Foundation
import PizziniCryptoCore

/// Replies, edits, delete for everyone and reactions, in 1:1 chats and
/// groups. The rules themselves live in `MessageActionRules` (pure and
/// tested); this file moves envelopes in and out and persists the result.
extension ChatStore {

    // MARK: - Keys for withdrawing superseded actions

    private enum ActionClass: String { case edit, delete, reaction }

    private func actionKey(_ scope: Data, _ cls: ActionClass, _ target: Data) -> String {
        scope.map { String(format: "%02x", $0) }.joined() + "|" + cls.rawValue + "|"
            + target.map { String(format: "%02x", $0) }.joined()
    }

    /// Withdraw an earlier, not yet acknowledged action of the same class
    /// on the same target, so a delayed retry cannot overtake its successor.
    private func withdrawPendingAction(_ key: String) {
        guard let old = pendingActionEntries.removeValue(forKey: key),
              let entry = outbox.entries[old],
              entry.deliveredAt == nil, entry.failedAt == nil
        else { return }
        outbox.entries.removeValue(forKey: old)
        Storage.deleteOutboxEntry(messageId: old)
    }

    /// The key under which the new action is remembered, and the keys of
    /// the earlier actions it supersedes (a delete also supersedes a
    /// pending edit). Pure: nothing is withdrawn until the new action has
    /// been handed to the transport.
    private func supersededActionKeys(_ action: MessageAction, scope: Data, target: Data) -> (own: String?, withdraw: [String]) {
        switch action {
        case .edit:
            let k = actionKey(scope, .edit, target); return (k, [k])
        case .deleteForEveryone:
            let k = actionKey(scope, .delete, target)
            return (k, [actionKey(scope, .edit, target), k])
        case .reaction:
            let k = actionKey(scope, .reaction, target); return (k, [k])
        case .reply:
            return (nil, [])
        }
    }

    /// Forget bookkeeping for actions whose outbox entry is gone,
    /// delivered or failed; the dictionary otherwise grows with every
    /// reaction and edit for the life of the process.
    @MainActor
    func prunePendingActionEntries() {
        pendingActionEntries = pendingActionEntries.filter { _, id in
            guard let e = outbox.entries[id] else { return false }
            return e.deliveredAt == nil && e.failedAt == nil
        }
    }

    // MARK: - 1:1 shipping

    /// Encrypt `inner` for one contact, queue it in the outbox and hand it
    /// to the relays. Returns the message id, or nil when nothing was sent
    /// (no relay, no session, no delivery chain, persist failure).
    @MainActor
    private func shipInnerEnvelope(_ inner: Data, forContactAt idx: Int) -> Data? {
        guard let session, !readyRelays.isEmpty, state.contacts[idx].sessionEstablished else {
            appendSystem(Self.couldNotSendNowText, to: idx)
            return nil
        }
        let contact = state.contacts[idx]
        guard let v2Token = mintV2DeliveryToken(forContactAt: idx) else {
            recoverChainAfterExhaustion(forContactAt: idx)
            appendSystem(Self.couldNotSendNowText, to: idx)
            return nil
        }
        let messageId = Self.makeMessageId()
        let sealed: Data
        do {
            sealed = try session.encryptSealed(peer: contact.identityPub, messageId: messageId, plaintext: inner)
        } catch {
            rollbackV2DeliveryToken(forContactAt: idx, mintedIndex: v2Token.index)
            appendSystem(Self.couldNotSendNowText, to: idx)
            return nil
        }
        let ttl = state.contacts[idx].ttlSeconds
        let now = Date()
        let wireToken = HashChainToken.encode(v2Token)
        // The same message for the contact's other devices (none for a single-device contact).
        let companions = sealCompanions(forContactAt: idx, messageId: messageId, inner: inner, ttl: ttl)
        var entry = OutboxEntry(
            messageId: messageId,
            recipientPeerId: contact.identityPub,
            sealedCiphertext: sealed,
            token: wireToken,
            ttl: TimeInterval(ttl),
            sentAt: now,
            retries: 0,
            deliveredAt: nil,
            failedAt: nil,
            relayedAt: nil,
            companions: companions.isEmpty ? nil : companions,
        )
        outbox.entries[messageId] = entry
        Storage.upsertOutboxEntry(entry)
        // Fail closed exactly like `sendV2`: never put ciphertext on the
        // wire from ratchet state that is not durably saved.
        guard persistSession() else {
            entry.failedAt = now
            outbox.entries[messageId] = entry
            Storage.upsertOutboxEntry(entry)
            appendSystem(Self.couldNotSendNowText, to: idx)
            return nil
        }
        let readyCount = readyRelays.count
        sendSealedToRelays(
            toPeer: contact.identityPub,
            sealedCiphertext: sealed,
            ttlSeconds: ttl,
            baseToken: wireToken,
        )
        sendCompanions(toPeer: contact.identityPub, companions: companions, ttl: ttl)
        // Our other devices show the same reply, edit, deletion or reaction.
        sendTranscripts(recipient: contact.identityPub, messageId: messageId, sentAt: now, inner: inner)
        if readyCount > 0 {
            entry.relayedAt = now
            entry.token = Data()
            entry.companions = entry.companions?.map { var c = $0; c.token = Data(); return c }
        }
        outbox.entries[messageId] = entry
        Storage.upsertOutboxEntry(entry)
        return messageId
    }

    static var couldNotSendNowText: String {
        String(localized: "Couldn't send this right now. Try again in a moment.", comment: "System line shown inside a chat when a reply, edit, deletion or reaction could not be sent because the connection or the secure state was not ready")
    }

    @MainActor
    private func contactIndex(of contact: Contact) -> Int? {
        contactIndex(forIdentity: contact.identityPub)
    }

    // MARK: - 1:1 sending

    /// Send a reply that quotes `target`. Returns false (and sends nothing)
    /// when the message could not be sent, so the composer keeps the draft.
    @discardableResult
    @MainActor
    func sendReply(_ text: String, to target: PersistedMessage, contact: Contact) -> Bool {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              let idx = contactIndex(of: contact),
              let ref = MessageActionRules.referenceId(of: target),
              target.deletedAt == nil,
              let inner = try? MessageActionCodec.encodeInner(.reply(target: ref, text: trimmed)),
              let messageId = shipInnerEnvelope(inner, forContactAt: idx)
        else { return false }
        let row = PersistedMessage(
            side: .me,
            text: trimmed,
            kind: state.contacts[idx].sessionEstablished ? .whisper : .preKey,
            bytes: inner.count,
            messageId: messageId,
            replyTo: ref,
        )
        state.contacts[idx].log.append(row)
        state.contacts[idx].lastMessageAt = row.timestamp
        persistContactSliceAndAppended(row, at: idx)
        return true
    }

    /// Edit one of my own messages (still inside the 48 hour window).
    @discardableResult
    @MainActor
    func editMessage(_ row: PersistedMessage, newText: String, contact: Contact) -> Bool {
        let trimmed = newText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let idx = contactIndex(of: contact), !trimmed.isEmpty,
              MessageActionRules.canEditOrDeleteOwn(row, now: Date()),
              let ref = MessageActionRules.referenceId(of: row)
        else { return false }
        return performOneToOne(.edit(target: ref, text: trimmed), at: idx)
    }

    @discardableResult
    @MainActor
    func deleteForEveryone(_ row: PersistedMessage, contact: Contact) -> Bool {
        guard let idx = contactIndex(of: contact),
              MessageActionRules.canEditOrDeleteOwn(row, now: Date()),
              let ref = MessageActionRules.referenceId(of: row)
        else { return false }
        guard performOneToOne(.deleteForEveryone(target: ref), at: idx) else { return false }
        // The delete is on its way; a copy of the original that is still
        // queued is cancelled. (If a retry slips out first, the receiver
        // keeps the delete and applies it when the message arrives.)
        withdrawUndeliveredOriginal(of: row)
        return true
    }

    /// `emoji == nil` removes my reaction.
    @discardableResult
    @MainActor
    func react(_ emoji: String?, to row: PersistedMessage, contact: Contact) -> Bool {
        guard let idx = contactIndex(of: contact), row.deletedAt == nil, row.kind != .system,
              let ref = MessageActionRules.referenceId(of: row)
        else { return false }
        return performOneToOne(.reaction(target: ref, emoji: emoji), at: idx)
    }

    @MainActor
    private func performOneToOne(_ action: MessageAction, at idx: Int) -> Bool {
        let now = Date()
        // Never stamp an action earlier than my previous one on the same
        // target, even if the local clock jumped backwards: the receiver
        // would call it stale and the sender would not know.
        let when = MessageActionRules.localActionTime(action, in: state.contacts[idx].log, now: now)
        guard let inner = try? MessageActionCodec.encodeInner(action, sentAtMs: messageActionStamp(when)) else {
            appendSystem(Self.couldNotChangeText, to: idx)
            return false
        }
        // Check the local rules BEFORE putting anything on the wire.
        var probe = state.contacts[idx].log
        guard MessageActionRules.apply(action, to: &probe, actor: .local, now: when).outcome == .applied else {
            appendSystem(Self.couldNotChangeText, to: idx)
            return false
        }
        let scope = state.contacts[idx].identityPub
        let keys = supersededActionKeys(action, scope: scope, target: action.target)
        guard let messageId = shipInnerEnvelope(inner, forContactAt: idx) else { return false }
        // The new action is on its way: only now withdraw its predecessors.
        for k in keys.withdraw where k != keys.own { withdrawPendingAction(k) }
        if let own = keys.own {
            withdrawPendingAction(own)
            pendingActionEntries[own] = messageId
        }
        prunePendingActionEntries()
        let result = MessageActionRules.apply(action, to: &state.contacts[idx].log, actor: .local, now: when)
        persistActionResult(result, contactAt: idx)
        if case .deleteForEveryone = action, let rowId = result.changedRowId { deleteTracking[rowId] = messageId }
        return true
    }

    /// True while a delete I sent has not been acknowledged yet.
    @MainActor
    func isDeleteUnconfirmed(rowId: UUID) -> Bool {
        guard let id = deleteTracking[rowId] else { return false }
        if let e = outbox.entries[id] { return e.deliveredAt == nil && e.failedAt == nil }
        if let status = outbox.groupMessageStatus(forId: id) { return status != .delivered && status != .failed }
        return false
    }

    static var couldNotChangeText: String {
        String(localized: "Couldn't change this message. It may be too old or already deleted.", comment: "System line shown inside a chat when an edit, deletion or reaction was refused because the message is too old, already deleted or not yours to change")
    }

    /// If the original message is still waiting in the outbox, cancel it
    /// instead of letting it arrive after its own deletion.
    @MainActor
    func withdrawUndeliveredOriginal(of row: PersistedMessage) {
        let ids = outbox.entries.values.filter { e in
            e.deliveredAt == nil && (
                (row.messageId != nil && e.messageId == row.messageId)
                    || (row.groupMessageId != nil && e.groupMessageId == row.groupMessageId)
                    || (row.attachment != nil && e.attachmentId == row.attachment?.attachmentId)
            )
        }.map(\.messageId)
        for id in ids {
            outbox.entries.removeValue(forKey: id)
            Storage.deleteOutboxEntry(messageId: id)
        }
    }

    // MARK: - Persisting a result

    @MainActor
    func persistActionResult(_ result: MessageActionResult, contactAt idx: Int) {
        guard result.outcome == .applied, let rowId = result.changedRowId,
              let row = state.contacts[idx].log.first(where: { $0.id == rowId })
        else { return }
        // Row and reactions in one transaction: a tombstone never sits
        // next to the reactions it just cleared.
        Storage.updateMessageAndReactions(contactId: state.contacts[idx].id, row)
        if let gone = result.removedAttachment { eraseAttachmentFile(of: gone) }
    }

    @MainActor
    func persistActionResult(_ result: MessageActionResult, groupAt gIdx: Int) {
        guard result.outcome == .applied, let rowId = result.changedRowId,
              let row = state.groups[gIdx].log.first(where: { $0.id == rowId })
        else { return }
        Storage.updateMessageAndReactions(groupId: state.groups[gIdx].id, row)
        if let gone = result.removedAttachment { eraseAttachmentFile(of: gone) }
    }

    // MARK: - Can a file go out right now?

    /// True when a file (a voice message) sent to `contact` would be
    /// accepted: a session, a connected relay and an established chat.
    /// Checked by the voice recorder BEFORE it lets go of a recording.
    @MainActor
    func canSendFileNow(to contact: Contact) -> Bool {
        guard session != nil, !readyRelays.isEmpty,
              let idx = contactIndex(forIdentity: contact.identityPub)
        else { return false }
        return state.contacts[idx].sessionEstablished
    }

    @MainActor
    func canSendGroupFileNow(groupId: Data) -> Bool {
        guard session != nil, !readyRelays.isEmpty, let myCard,
              let gIdx = groupIndex(forId: groupId)
        else { return false }
        return state.groups[gIdx].canSend(asLocal: myCard.peerId)
            && !state.groups[gIdx].pendingInvitation
    }

    // MARK: - Attachment files

    /// True when some row in any chat still points at `relativePath`.
    @MainActor
    func attachmentPathIsReferenced(_ relativePath: String) -> Bool {
        state.contacts.contains { $0.log.contains { $0.attachment?.sandboxRelativePath == relativePath } }
            || state.groups.contains { $0.log.contains { $0.attachment?.sandboxRelativePath == relativePath } }
    }

    /// Erase the stored file of a deleted attachment row. It works from the
    /// path the row recorded, and only when no other row (of any contact or
    /// group) still points at the same file. The wire attachment id is
    /// chosen by the sender and is not unique across senders, so it is
    /// never used to find files.
    @MainActor
    func eraseAttachmentFile(of info: AttachmentInfo) {
        guard let rel = info.sandboxRelativePath, !attachmentPathIsReferenced(rel) else { return }
        AttachmentSandbox.eraseStoredFile(relativePath: rel)
    }

    // MARK: - Action ledger

    @MainActor
    func persistLedger() {
        Storage.saveActionLedger(actionLedger)
    }

    /// A chat was removed: forget its tombstones and waiting actions.
    @MainActor
    func forgetActionLedger(scope: Data) {
        actionLedger.removeScope(scope)
        persistLedger()
    }

    /// Prune expired entries (called at launch and from the periodic pass).
    @MainActor
    func pruneActionLedger(now: Date = Date()) {
        if actionLedger.prune(now: now) { persistLedger() }
    }

    /// Remember a message deleted for everyone so a retransmission of it
    /// cannot bring it back.
    @MainActor
    func registerTombstone(
        scope: Data, author: Data, row: PersistedMessage, removed: AttachmentInfo?, queueTTL: TimeInterval,
    ) {
        var refs = MessageActionRules.references(of: row)
        if let a = removed?.attachmentId { refs.append(a) }
        actionLedger.addTombstones(scope: scope, refs: refs, author: author, now: Date(), queueTTL: queueTTL)
        persistLedger()
    }

    /// Settle the ledger after a peer's action was applied (or not):
    /// a delete leaves a tombstone, an edit or delete whose target is not
    /// here yet is kept until the target arrives.
    @MainActor
    func recordPeerAction(
        _ action: MessageAction, result: MessageActionResult, log: [PersistedMessage],
        scope: Data, author: Data, sentAt: Date, queueTTL: TimeInterval,
    ) {
        // Something that is already here under that reference (even by
        // another author) is not "still to arrive".
        func exists(_ target: Data) -> Bool {
            MessageActionRules.locate(target: target, in: log, where: { _ in true }) != nil
        }
        switch (action, result.outcome) {
        case (.deleteForEveryone, .applied):
            if let id = result.changedRowId, let row = log.first(where: { $0.id == id }) {
                registerTombstone(scope: scope, author: author, row: row, removed: result.removedAttachment, queueTTL: queueTTL)
            }
        case (.edit(let target, let text), .ignored(.unknownTarget)) where !exists(target):
            if actionLedger.addPending(
                scope: scope, target: target, author: author, kind: .edit, text: text,
                sentAt: sentAt, now: Date(), queueTTL: queueTTL,
            ) { persistLedger() }
        case (.deleteForEveryone(let target), .ignored(.unknownTarget)) where !exists(target):
            if actionLedger.addPending(
                scope: scope, target: target, author: author, kind: .delete, text: nil,
                sentAt: sentAt, now: Date(), queueTTL: queueTTL,
            ) { persistLedger() }
        default:
            break
        }
    }

    /// A new inbound content row (text, reply, attachment) arrived: apply
    /// the edits and delete that reached us before it did. Authorship and
    /// the 48 hour window are checked by the same rules as a live action.
    @MainActor
    func applyPendingActions(forNewRowId rowId: UUID, contactAt idx: Int) {
        guard let row = state.contacts[idx].log.first(where: { $0.id == rowId }) else { return }
        let scope = state.contacts[idx].identityPub
        let waiting = actionLedger.takePending(
            scope: scope, author: scope, references: MessageActionRules.references(of: row), now: Date(),
        )
        guard !waiting.isEmpty else { return }
        let ttl = TimeInterval(state.contacts[idx].ttlSeconds)
        for w in waiting {
            let action: MessageAction = w.kind == .edit
                ? .edit(target: w.target, text: w.text ?? "")
                : .deleteForEveryone(target: w.target)
            let result = MessageActionRules.apply(
                action, to: &state.contacts[idx].log, actor: .peer(identity: scope, inGroup: false),
                now: Date(), sentAt: w.sentAt,
            )
            if case .deleteForEveryone = action, result.outcome == .applied {
                recordPeerAction(action, result: result, log: state.contacts[idx].log,
                                 scope: scope, author: scope, sentAt: w.sentAt, queueTTL: ttl)
            }
            persistActionResult(result, contactAt: idx)
        }
        persistLedger()
    }

    @MainActor
    func applyPendingActions(forNewRowId rowId: UUID, groupAt gIdx: Int) {
        guard let row = state.groups[gIdx].log.first(where: { $0.id == rowId }),
              let author = row.senderPeerId
        else { return }
        let scope = state.groups[gIdx].id
        let waiting = actionLedger.takePending(
            scope: scope, author: author, references: MessageActionRules.references(of: row), now: Date(),
        )
        guard !waiting.isEmpty else { return }
        for w in waiting {
            let action: MessageAction = w.kind == .edit
                ? .edit(target: w.target, text: w.text ?? "")
                : .deleteForEveryone(target: w.target)
            let result = MessageActionRules.apply(
                action, to: &state.groups[gIdx].log, actor: .peer(identity: author, inGroup: true),
                now: Date(), sentAt: w.sentAt,
            )
            if case .deleteForEveryone = action, result.outcome == .applied {
                recordPeerAction(action, result: result, log: state.groups[gIdx].log,
                                 scope: scope, author: author, sentAt: w.sentAt,
                                 queueTTL: MessageActionLedger.maxRetention)
            }
            persistActionResult(result, groupAt: gIdx)
        }
        persistLedger()
    }

    /// True when an inbound content row with one of `refs` from `author`
    /// must be dropped because that message was deleted for everyone.
    @MainActor
    func isTombstoned(scope: Data, refs: [Data], author: Data) -> Bool {
        actionLedger.isTombstoned(scope: scope, refs: refs, author: author, now: Date())
    }

    // MARK: - Delete for me (local only)

    @MainActor
    func deleteForMe(_ row: PersistedMessage, contact: Contact) {
        guard let idx = contactIndex(of: contact) else { return }
        guard let pos = state.contacts[idx].log.firstIndex(where: { $0.id == row.id }) else { return }
        let removed = state.contacts[idx].log.remove(at: pos)
        Storage.deleteMessage(id: removed.id)
        if let a = removed.attachment { eraseAttachmentFile(of: a) }
        // Our other devices drop the same message.
        if let ref = MessageActionRules.referenceId(of: removed) {
            sendAccountSync(.messageRemoved(scope: state.contacts[idx].identityPub, reference: ref))
        }
    }

    @MainActor
    func deleteGroupMessageForMe(_ row: PersistedMessage, groupId: Data) {
        guard let gIdx = groupIndex(forId: groupId),
              let pos = state.groups[gIdx].log.firstIndex(where: { $0.id == row.id })
        else { return }
        let removed = state.groups[gIdx].log.remove(at: pos)
        Storage.deleteMessage(id: removed.id)
        if let a = removed.attachment { eraseAttachmentFile(of: a) }
        if let ref = MessageActionRules.referenceId(of: removed) {
            sendAccountSync(.messageRemoved(scope: state.groups[gIdx].id, reference: ref))
        }
    }

    // MARK: - 1:1 receiving

    /// Handle kinds 0x0D to 0x10 from an authenticated, unblocked contact.
    /// Every well-formed or malformed action is acknowledged, whether or
    /// not it changed anything, so the sender's outbox settles and the
    /// acknowledgement reveals nothing about which messages we hold.
    @MainActor
    func handleMessageAction(
        kind: RelayClient.InnerEnvelopeKind,
        payload: Data,
        contactIdx idx: Int,
        fromPeer peer: Data,
        ackId: Data,
        sealedSize: Int,
        via client: RelayClient,
    ) {
        let action: MessageAction
        let sentAtMs: UInt64
        do {
            (action, sentAtMs) = try MessageActionCodec.decodeStamped(kind: kind.rawValue, body: payload)
        } catch {
            pzLog("[pizzini] message action 0x\(String(kind.rawValue, radix: 16)) from \(short(peer)) rejected: \(error)")
            emitAck(for: ackId, toPeer: peer, via: client)
            return
        }
        if case .reply(let target, let text) = action {
            // Same path as chat: row, read receipt, haptic, ACK.
            handleChatPayload(
                Data(text.utf8), sealedSize: sealedSize, contactIdx: idx, ackId: ackId, via: client,
                replyTo: target,
            )
            return
        }
        let sentAt = messageActionTime(stamp: sentAtMs, now: Date())
        let result = MessageActionRules.apply(
            action, to: &state.contacts[idx].log, actor: .peer(identity: peer, inGroup: false), now: Date(),
            sentAt: sentAt,
        )
        if result.outcome != .applied {
            pzLog("[pizzini] message action from \(short(peer)) ignored: \(result.outcome)")
        }
        persistActionResult(result, contactAt: idx)
        recordPeerAction(
            action, result: result, log: state.contacts[idx].log, scope: peer, author: peer,
            sentAt: sentAt, queueTTL: TimeInterval(state.contacts[idx].ttlSeconds),
        )
        // Always acknowledged: the acknowledgement must not reveal whether
        // the target is here, was applied, or was only remembered.
        emitAck(for: ackId, toPeer: peer, via: client)
    }

    // MARK: - Groups: sending

    @discardableResult
    @MainActor
    func sendGroupReply(_ text: String, to target: PersistedMessage, groupId: Data) -> Bool {
        guard target.deletedAt == nil, let ref = MessageActionRules.referenceId(of: target) else { return false }
        return sendGroupMessage(groupId: groupId, text: text, replyTo: ref)
    }

    @discardableResult
    @MainActor
    func editGroupMessage(_ row: PersistedMessage, newText: String, groupId: Data) -> Bool {
        let trimmed = newText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, MessageActionRules.canEditOrDeleteOwn(row, now: Date()),
              let ref = MessageActionRules.referenceId(of: row)
        else { return false }
        return performGroup(.edit(target: ref, text: trimmed), groupId: groupId)
    }

    @discardableResult
    @MainActor
    func deleteGroupMessageForEveryone(_ row: PersistedMessage, groupId: Data) -> Bool {
        guard MessageActionRules.canEditOrDeleteOwn(row, now: Date()),
              let ref = MessageActionRules.referenceId(of: row)
        else { return false }
        guard performGroup(.deleteForEveryone(target: ref), groupId: groupId) else { return false }
        withdrawUndeliveredOriginal(of: row)
        return true
    }

    @discardableResult
    @MainActor
    func reactInGroup(_ emoji: String?, to row: PersistedMessage, groupId: Data) -> Bool {
        guard row.deletedAt == nil, row.kind != .system,
              let ref = MessageActionRules.referenceId(of: row)
        else { return false }
        return performGroup(.reaction(target: ref, emoji: emoji), groupId: groupId)
    }

    @MainActor
    private func performGroup(_ action: MessageAction, groupId: Data) -> Bool {
        guard let gIdx = groupIndex(forId: groupId) else { return false }
        let when = MessageActionRules.localActionTime(action, in: state.groups[gIdx].log, now: Date())
        var probe = state.groups[gIdx].log
        guard MessageActionRules.apply(action, to: &probe, actor: .local, now: when).outcome == .applied else {
            appendGroupSystem(groupAt: gIdx, Self.couldNotChangeText)
            Storage.upsertGroup(state.groups[gIdx])
            return false
        }
        lastGroupSendId = nil
        guard sendGroupAction(groupId: groupId, action: action, sentAt: when),
              let gIdx2 = groupIndex(forId: groupId)
        else { return false }
        let result = MessageActionRules.apply(action, to: &state.groups[gIdx2].log, actor: .local, now: when)
        persistActionResult(result, groupAt: gIdx2)
        if case .deleteForEveryone = action, let rowId = result.changedRowId, let gid = lastGroupSendId {
            deleteTracking[rowId] = gid
        }
        return true
    }

    // MARK: - Groups: receiving

    /// Apply a decoded group action. `sender` is the authenticated
    /// sender-key sender; it is the only identity that may edit or delete
    /// (rows with another `senderPeerId`, and my own rows, are invisible
    /// to these two actions).
    @MainActor
    func applyGroupAction(
        _ action: MessageAction,
        groupAt gIdx: Int,
        sender: Data,
        ciphertext: Data,
        pairwiseMessageId: Data,
        sentAtMs: UInt64? = nil,
    ) {
        let groupId = state.groups[gIdx].id
        if case .reply(let target, let text) = action {
            appendReceivedGroupText(
                groupAt: gIdx, groupId: groupId, sender: sender, text: text,
                ciphertext: ciphertext, pairwiseMessageId: pairwiseMessageId, replyTo: target,
            )
            return
        }
        let sentAt = sentAtMs.map { messageActionTime(stamp: $0, now: Date()) }
        let result = MessageActionRules.apply(
            action, to: &state.groups[gIdx].log, actor: .peer(identity: sender, inGroup: true), now: Date(),
            sentAt: sentAt,
        )
        if result.outcome != .applied {
            pzLog("[pizzini.group] groupAction from \(short(sender)) ignored: \(result.outcome)")
        }
        persistActionResult(result, groupAt: gIdx)
        recordPeerAction(
            action, result: result, log: state.groups[gIdx].log, scope: groupId, author: sender,
            sentAt: sentAt ?? Date(), queueTTL: MessageActionLedger.maxRetention,
        )
    }
}
