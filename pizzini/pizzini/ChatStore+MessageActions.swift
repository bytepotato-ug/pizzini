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

    /// A delete for everyone also supersedes any pending edit.
    private func withdrawBeforeAction(_ action: MessageAction, scope: Data, target: Data) -> String? {
        switch action {
        case .edit:
            let k = actionKey(scope, .edit, target); withdrawPendingAction(k); return k
        case .deleteForEveryone:
            withdrawPendingAction(actionKey(scope, .edit, target))
            let k = actionKey(scope, .delete, target); withdrawPendingAction(k); return k
        case .reaction:
            let k = actionKey(scope, .reaction, target); withdrawPendingAction(k); return k
        case .reply:
            return nil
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
        if readyCount > 0 {
            entry.relayedAt = now
            entry.token = Data()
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
        withdrawUndeliveredOriginal(of: row)
        return performOneToOne(.deleteForEveryone(target: ref), at: idx)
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
        guard let inner = try? MessageActionCodec.encodeInner(action) else { return false }
        // Check the local rules BEFORE putting anything on the wire.
        var probe = state.contacts[idx].log
        guard MessageActionRules.apply(action, to: &probe, actor: .local, now: Date()).outcome == .applied else {
            return false
        }
        let scope = state.contacts[idx].identityPub
        let key = withdrawBeforeAction(action, scope: scope, target: action.target)
        guard let messageId = shipInnerEnvelope(inner, forContactAt: idx) else { return false }
        if let key { pendingActionEntries[key] = messageId }
        let result = MessageActionRules.apply(action, to: &state.contacts[idx].log, actor: .local, now: Date())
        persistActionResult(result, contactAt: idx)
        return true
    }

    /// If the original message is still waiting in the outbox, cancel it
    /// instead of letting it arrive after its own deletion.
    @MainActor
    private func withdrawUndeliveredOriginal(of row: PersistedMessage) {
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
    private func persistActionResult(_ result: MessageActionResult, contactAt idx: Int) {
        guard result.outcome == .applied, let rowId = result.changedRowId,
              let row = state.contacts[idx].log.first(where: { $0.id == rowId })
        else { return }
        Storage.updateContactMessage(contactId: state.contacts[idx].id, row)
        Storage.setReactions(messageRowId: row.id, row.reactions)
        if let gone = result.removedAttachment {
            AttachmentSandbox.erase(attachmentId: gone.attachmentId)
        }
    }

    @MainActor
    private func persistActionResult(_ result: MessageActionResult, groupAt gIdx: Int) {
        guard result.outcome == .applied, let rowId = result.changedRowId,
              let row = state.groups[gIdx].log.first(where: { $0.id == rowId })
        else { return }
        Storage.updateGroupMessage(groupId: state.groups[gIdx].id, row)
        Storage.setReactions(messageRowId: row.id, row.reactions)
        if let gone = result.removedAttachment {
            AttachmentSandbox.erase(attachmentId: gone.attachmentId)
        }
    }

    // MARK: - Delete for me (local only)

    @MainActor
    func deleteForMe(_ row: PersistedMessage, contact: Contact) {
        guard let idx = contactIndex(of: contact) else { return }
        guard let pos = state.contacts[idx].log.firstIndex(where: { $0.id == row.id }) else { return }
        let removed = state.contacts[idx].log.remove(at: pos)
        Storage.deleteMessage(id: removed.id)
        if let a = removed.attachment { AttachmentSandbox.erase(attachmentId: a.attachmentId) }
    }

    @MainActor
    func deleteGroupMessageForMe(_ row: PersistedMessage, groupId: Data) {
        guard let gIdx = groupIndex(forId: groupId),
              let pos = state.groups[gIdx].log.firstIndex(where: { $0.id == row.id })
        else { return }
        let removed = state.groups[gIdx].log.remove(at: pos)
        Storage.deleteMessage(id: removed.id)
        if let a = removed.attachment { AttachmentSandbox.erase(attachmentId: a.attachmentId) }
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
        do {
            action = try MessageActionCodec.decode(kind: kind.rawValue, body: payload)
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
        let result = MessageActionRules.apply(
            action, to: &state.contacts[idx].log, actor: .peer(identity: peer, inGroup: false), now: Date(),
        )
        if result.outcome != .applied {
            pzLog("[pizzini] message action from \(short(peer)) ignored: \(result.outcome)")
        }
        persistActionResult(result, contactAt: idx)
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
        withdrawUndeliveredOriginal(of: row)
        return performGroup(.deleteForEveryone(target: ref), groupId: groupId)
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
        var probe = state.groups[gIdx].log
        guard MessageActionRules.apply(action, to: &probe, actor: .local, now: Date()).outcome == .applied else {
            return false
        }
        guard sendGroupAction(groupId: groupId, action: action),
              let gIdx2 = groupIndex(forId: groupId)
        else { return false }
        let result = MessageActionRules.apply(action, to: &state.groups[gIdx2].log, actor: .local, now: Date())
        persistActionResult(result, groupAt: gIdx2)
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
    ) {
        let groupId = state.groups[gIdx].id
        if case .reply(let target, let text) = action {
            appendReceivedGroupText(
                groupAt: gIdx, groupId: groupId, sender: sender, text: text,
                ciphertext: ciphertext, pairwiseMessageId: pairwiseMessageId, replyTo: target,
            )
            return
        }
        let result = MessageActionRules.apply(
            action, to: &state.groups[gIdx].log, actor: .peer(identity: sender, inGroup: true), now: Date(),
        )
        if result.outcome != .applied {
            pzLog("[pizzini.group] groupAction from \(short(sender)) ignored: \(result.outcome)")
        }
        persistActionResult(result, groupAt: gIdx)
    }
}
