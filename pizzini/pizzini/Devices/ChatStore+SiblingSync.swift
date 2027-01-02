import Foundation
import PizziniCryptoCore

/// Everything one device does that the other devices of the same account must
/// show too (docs/PROTOCOL.md 11.9, docs/DEVICES-AND-BACKUP.md 3.6): the content
/// of a chat (`sentTranscript`), what has been read (`readSync`) and the state
/// of accounts, chats, contacts and groups (`accountSync`).
///
/// Receiver rules, all of them: the envelope's verified identity is our own,
/// its device is another one that our own list names (`isOwnSibling`); strict
/// decoding; a change is applied idempotently and never answered by a change of
/// our own, so two devices cannot echo each other; a timestamp more than a day
/// ahead is refused.
extension ChatStore {
    enum SiblingTarget {
        case contact(Int)
        case group(Int)
    }

    // MARK: - Reading a target

    private func siblingScopeID(_ t: SiblingTarget) -> Data {
        switch t {
        case .contact(let i): state.contacts[i].identityPub
        case .group(let g): state.groups[g].id
        }
    }

    private func siblingLog(_ t: SiblingTarget) -> [PersistedMessage] {
        switch t {
        case .contact(let i): state.contacts[i].log
        case .group(let g): state.groups[g].log
        }
    }

    /// Add `row` (a message this account sent from another device) to the chat.
    /// Copies of an older message can arrive after newer rows: the log stays in time order.
    @MainActor
    private func appendSiblingRow(_ row: PersistedMessage, to t: SiblingTarget) {
        switch t {
        case .contact(let idx):
            state.contacts[idx].log.append(row)
            state.contacts[idx].log.sort { $0.timestamp < $1.timestamp }
            state.contacts[idx].lastMessageAt = max(state.contacts[idx].lastMessageAt ?? row.timestamp, row.timestamp)
            persistContactSliceAndAppended(row, at: idx)
        case .group(let gIdx):
            state.groups[gIdx].log.append(row)
            state.groups[gIdx].log.sort { $0.timestamp < $1.timestamp }
            state.groups[gIdx].lastMessageAt = max(state.groups[gIdx].lastMessageAt ?? row.timestamp, row.timestamp)
            Storage.appendGroupMessage(groupId: state.groups[gIdx].id, row)
            Storage.upsertGroup(state.groups[gIdx])
        }
    }

    // MARK: - sentTranscript (0x14)

    /// A message, or an action on a message, that another device of ours sent.
    @MainActor
    func handleSentTranscript(_ payload: Data) {
        guard let t = SentTranscript.decode(payload),
              DeviceReceiveRules.isPlausible(sentAtMillis: t.sentAtMillis, now: Date()),
              let scope = SiblingScope(t.recipient), let own = myIdentityPublicCached,
              let kind = t.innerKind else { return }
        let target: SiblingTarget
        switch scope {
        case .contact(let id):
            guard id != own, let idx = contactIndex(forIdentity: id) else { return }
            target = .contact(idx)
        case .group(let gid):
            guard let gIdx = groupIndex(forId: gid) else { return }
            target = .group(gIdx)
        }
        let when = Date(timeIntervalSince1970: TimeInterval(t.sentAtMillis) / 1000)
        let body = Data(t.inner.dropFirst())
        switch kind {
        case RelayClient.InnerEnvelopeKind.chat.rawValue:
            guard let text = String(data: body, encoding: .utf8) else { return }
            addSiblingText(text, replyTo: nil, id: t.messageId, when: when, innerBytes: t.inner.count, to: target)
        case RelayClient.InnerEnvelopeKind.reply.rawValue,
             RelayClient.InnerEnvelopeKind.edit.rawValue,
             RelayClient.InnerEnvelopeKind.deleteForEveryone.rawValue,
             RelayClient.InnerEnvelopeKind.reaction.rawValue:
            guard let decoded = try? MessageActionCodec.decodeStamped(kind: kind, body: body) else { return }
            if case .reply(let replyTarget, let text) = decoded.action {
                addSiblingText(text, replyTo: replyTarget, id: t.messageId, when: when, innerBytes: t.inner.count, to: target)
            } else {
                applySiblingAction(decoded.action, stamp: decoded.sentAtMs, to: target)
            }
        case RelayClient.InnerEnvelopeKind.fileChunk.rawValue:
            addSiblingChunk(body, when: when, to: target)
        default:
            return
        }
    }

    @MainActor
    private func addSiblingText(_ text: String, replyTo: Data?, id: Data, when: Date, innerBytes: Int, to target: SiblingTarget) {
        guard let own = myIdentityPublicCached else { return }
        let row: PersistedMessage
        switch target {
        case .contact(let idx):
            // Already shown (a duplicate, or the same message from two relays).
            guard !state.contacts[idx].log.contains(where: { $0.side == .me && $0.messageId == id }) else { return }
            row = PersistedMessage(side: .me, text: text, kind: .whisper, bytes: innerBytes, timestamp: when, messageId: id, replyTo: replyTo)
        case .group:
            guard !siblingLog(target).contains(where: { $0.refId == id }) else { return }
            row = PersistedMessage(side: .me, text: text, kind: .whisper, bytes: innerBytes, timestamp: when, replyTo: replyTo, refId: id)
        }
        // A message this account deleted for everyone before its copy arrived stays gone.
        if isTombstoned(scope: siblingScopeID(target), refs: [id], author: own) { return }
        appendSiblingRow(row, to: target)
        applyPendingSiblingActions(forNewRowId: row.id, to: target)
    }

    /// An edit, a delete for everyone or a reaction made on another device of ours.
    /// The rules are those of a local action (`.local`: rows of ours only, the
    /// reaction is ours), the ordering is the sender's stamp as for a peer's action.
    @MainActor
    private func applySiblingAction(_ action: MessageAction, stamp: UInt64, to target: SiblingTarget) {
        guard let own = myIdentityPublicCached else { return }
        let now = Date()
        let sentAt = messageActionTime(stamp: stamp, now: now)
        let scopeID = siblingScopeID(target)
        switch target {
        case .contact(let idx):
            let result = MessageActionRules.apply(action, to: &state.contacts[idx].log, actor: .local, now: now, sentAt: sentAt)
            persistActionResult(result, contactAt: idx)
            recordPeerAction(action, result: result, log: state.contacts[idx].log, scope: scopeID, author: own,
                             sentAt: sentAt, queueTTL: TimeInterval(state.contacts[idx].ttlSeconds))
        case .group(let gIdx):
            let result = MessageActionRules.apply(action, to: &state.groups[gIdx].log, actor: .local, now: now, sentAt: sentAt)
            persistActionResult(result, groupAt: gIdx)
            recordPeerAction(action, result: result, log: state.groups[gIdx].log, scope: scopeID, author: own,
                             sentAt: sentAt, queueTTL: MessageActionLedger.maxRetention)
        }
    }

    /// An edit or delete that overtook the message it is about is applied now.
    @MainActor
    private func applyPendingSiblingActions(forNewRowId rowId: UUID, to target: SiblingTarget) {
        guard let own = myIdentityPublicCached,
              let row = siblingLog(target).first(where: { $0.id == rowId }) else { return }
        let scopeID = siblingScopeID(target)
        let waiting = actionLedger.takePending(scope: scopeID, author: own, references: MessageActionRules.references(of: row), now: Date())
        guard !waiting.isEmpty else { return }
        for w in waiting {
            let action: MessageAction = w.kind == .edit ? .edit(target: w.target, text: w.text ?? "") : .deleteForEveryone(target: w.target)
            switch target {
            case .contact(let idx):
                let result = MessageActionRules.apply(action, to: &state.contacts[idx].log, actor: .local, now: Date(), sentAt: w.sentAt)
                if case .deleteForEveryone = action, result.outcome == .applied {
                    recordPeerAction(action, result: result, log: state.contacts[idx].log, scope: scopeID, author: own,
                                     sentAt: w.sentAt, queueTTL: TimeInterval(state.contacts[idx].ttlSeconds))
                }
                persistActionResult(result, contactAt: idx)
            case .group(let gIdx):
                let result = MessageActionRules.apply(action, to: &state.groups[gIdx].log, actor: .local, now: Date(), sentAt: w.sentAt)
                if case .deleteForEveryone = action, result.outcome == .applied {
                    recordPeerAction(action, result: result, log: state.groups[gIdx].log, scope: scopeID, author: own,
                                     sentAt: w.sentAt, queueTTL: MessageActionLedger.maxRetention)
                }
                persistActionResult(result, groupAt: gIdx)
            }
        }
        persistLedger()
    }

    /// One chunk of a file or voice note another device of ours sent. The finished
    /// file is stored like the sender's own copy (`isInbound == false`): it was
    /// not received from a stranger, so the "no automatic media" setting of this
    /// device, which guards incoming files, does not hide it.
    @MainActor
    private func addSiblingChunk(_ body: Data, when: Date, to target: SiblingTarget) {
        guard let own = myIdentityPublicCached, let envelope = try? FileChunkEnvelope.decode(body) else { return }
        let scopeID = siblingScopeID(target)
        guard case .complete(let completion) = siblingReassembler.feed(envelope: envelope, fromPeer: scopeID) else { return }
        let relPath = sandboxRelativePath(forURL: completion.url)
        if siblingLog(target).contains(where: { $0.attachment?.attachmentId == completion.attachmentId })
            || isTombstoned(scope: scopeID, refs: [completion.attachmentId], author: own) {
            if let relPath, !attachmentPathIsReferenced(relPath) { AttachmentSandbox.eraseStoredFile(relativePath: relPath) }
            return
        }
        let info = AttachmentInfo(
            attachmentId: completion.attachmentId, filename: completion.sanitizedFilename, byteSize: completion.totalSize,
            mime: AttachmentMime.safe(completion.mime), tier: completion.tier, sandboxRelativePath: relPath, isInbound: false,
        )
        let row = PersistedMessage(side: .me, text: "", kind: .attachment, bytes: Int(completion.totalSize), timestamp: when, attachment: info)
        appendSiblingRow(row, to: target)
        applyPendingSiblingActions(forNewRowId: row.id, to: target)
    }

    // MARK: - readSync (0x15)

    /// The "last seen" mark of a chat moves forward to what the other device read. It
    /// never moves backwards and never beyond now. For a group the mark is the group's.
    @MainActor
    func handleReadSync(_ payload: Data) {
        guard let s = ReadSync.decode(payload), let scope = SiblingScope(s.scope) else { return }
        let at = min(Date(timeIntervalSince1970: TimeInterval(s.readAtMillis) / 1000), Date())
        switch scope {
        case .contact(let id):
            guard let idx = contactIndex(forIdentity: id), (state.contacts[idx].lastSeenAt ?? .distantPast) < at else { return }
            state.contacts[idx].lastSeenAt = at
            Storage.upsertContact(state.contacts[idx])
        case .group(let gid):
            guard let gIdx = groupIndex(forId: gid), (state.groups[gIdx].lastSeenAt ?? .distantPast) < at else { return }
            state.groups[gIdx].lastSeenAt = at
            Storage.upsertGroup(state.groups[gIdx])
        }
        refreshAppBadge()
    }

    // MARK: - accountSync (0x16): sending

    /// Tell our other devices about a change. Replacing changes keep their stamp
    /// here too, so an older change arriving from another device cannot undo this one.
    @MainActor
    func sendAccountSync(_ change: AccountSync.Change, at date: Date = Date()) {
        guard let own = myIdentityPublicCached else { return }
        let siblings = devices.siblings(ownIdentity: own)
        guard !siblings.isEmpty else { return }
        let sync = AccountSync(stampMillis: UInt64(max(0, date.timeIntervalSince1970 * 1000)), change: change)
        if let key = sync.lastWriterKey { Storage.setSyncStamp(key, sync.stampMillis) }
        var plain = Data([RelayClient.InnerEnvelopeKind.accountSync.rawValue])
        plain.append(sync.encode())
        for d in siblings { sendToSibling(device: d, plaintext: plain, messageId: Self.makeMessageId(), ttl: 7 * 86_400) }
    }

    @MainActor
    func syncContactChanged(at idx: Int) {
        let c = state.contacts[idx]
        sendAccountSync(.contactChanged(AccountSync.ContactState(
            identity: c.identityPub,
            verifiedAtMillis: Self.millis(c.verifiedAt),
            mutedAtMillis: Self.millis(c.mutedAt),
            ttlSeconds: c.ttlSeconds,
            receiptsMode: Self.receiptsModeByte(c.readReceiptsMode),
            name: c.displayName,
        )))
    }

    @MainActor
    func syncContactAdded(at idx: Int) {
        let c = state.contacts[idx]
        let list = devices.lists[c.identityPub]?.encode() ?? Data()
        sendAccountSync(.contactAdded(
            identity: c.identityPub, source: Self.sourceByte(c.addedVia), addedAtMillis: Self.millis(c.addedAt),
            name: c.displayName, deviceList: list.count <= AccountSync.maximumListBytes ? list : Data(),
        ))
    }

    @MainActor
    func syncDefaultReadReceipts() {
        sendAccountSync(.settings([(AccountSync.SettingKey.defaultReadReceipts.rawValue, state.defaultReadReceiptsEnabled ? 1 : 0)]))
    }

    private static func millis(_ d: Date?) -> UInt64 { d.map { UInt64(max(1, $0.timeIntervalSince1970 * 1000)) } ?? 0 }

    private static func receiptsModeByte(_ m: ReadReceiptsMode) -> UInt8 {
        switch m {
        case .followDefault: 0
        case .alwaysOn: 1
        case .alwaysOff: 2
        }
    }

    private static func receiptsMode(_ b: UInt8) -> ReadReceiptsMode {
        switch b {
        case 1: .alwaysOn
        case 2: .alwaysOff
        default: .followDefault
        }
    }

    private static func sourceByte(_ s: ContactSource) -> UInt8 {
        switch s {
        case .qrScan: 0
        case .pastedText: 1
        case .unknown: 2
        }
    }

    // MARK: - accountSync (0x16): receiving

    /// The limits live in `AccountSyncRules` (replayed by the Rust client core); these names stay for the callers.
    static let maximumSyncedTTL = AccountSyncRules.maximumSyncedTTL
    static let maximumStampSkewMillis = AccountSyncRules.maximumStampSkewMillis
    static let maximumSyncedBlocks = AccountSyncRules.maximumSyncedBlocks

    @MainActor
    func handleAccountSync(_ payload: Data) {
        guard let sync = AccountSync.decode(payload), let own = myIdentityPublicCached else { return }
        let now = Date()
        let nowMs = UInt64(now.timeIntervalSince1970 * 1000)
        // A stamp from the future is clamped to a little ahead of this clock: a stolen device that is
        // still listed (until it is removed it speaks as one of ours) cannot pin an object to a stamp
        // that no later change could beat, nor empty a chat "up to" a time that has not come.
        let stampMs = AccountSyncRules.clampedStamp(sync.stampMillis, nowMillis: nowMs)
        if let key = sync.lastWriterKey {
            // Last writer wins, per object. An equal stamp is the same change again. The stamp is
            // stored only after the change was validated and applied (below).
            if AccountSyncRules.isStale(held: Storage.syncStamp(key), clamped: stampMs) { return }
        }
        let stampDate = Date(timeIntervalSince1970: TimeInterval(stampMs) / 1000)
        var applied = true
        switch sync.change {
        case .chatCleared(let scope):
            guard let s = SiblingScope(scope) else { return }
            clearChatFromSibling(s, upTo: stampDate)
        case let .messageRemoved(scope, reference):
            guard let s = SiblingScope(scope) else { return }
            removeMessageFromSibling(s, reference: reference)
        case let .blockChanged(identity, blocked):
            // Only for a contact we hold, or while the block list is small: a device that is not what it
            // seems cannot fill the list and the stamp table with identities nobody knows.
            guard AccountSyncRules.blockChangeAllowed(
                identity: identity, ownIdentity: own, isContact: contactIndex(forIdentity: identity) != nil,
                alreadyBlocked: state.blockedIdentities.contains(identity), blockedCount: state.blockedIdentities.count,
            ) else { return }
            if blocked { blockIdentity(identity, syncToSiblings: false) } else { unblockIdentity(identity, syncToSiblings: false) }
        case let .contactAdded(identity, _, addedAt, name, list):
            // The origin the sibling names is not taken: a sibling cannot make a contact look as if it was met in person here.
            addContactFromSibling(identity: identity, source: .pastedText, addedAtMillis: addedAt, name: name, listWire: list)
        case .contactChanged(let s):
            applied = applyContactChange(s)
        case .contactRemoved(let identity):
            guard identity != own else { return }
            guard let idx = contactIndex(forIdentity: identity) else {
                // Already gone here, but the register may still hold chains issued to it.
                revokeIssuedChains(of: identity)
                return
            }
            deleteContact(state.contacts[idx], syncToSiblings: false)
        case let .groupDecision(groupId, decision):
            switch decision {
            case .accepted: _ = acceptGroupInvitation(groupId: groupId, syncToSiblings: false)
            case .declined: _ = declineGroupInvitation(groupId: groupId, syncToSiblings: false)
            case .left: _ = leaveGroup(groupId: groupId, syncToSiblings: false)
            }
        case let .groupOpRequest(groupId, requestId, kind):
            // Only device 1 signs group operations (13.9); another device ignores a request.
            serveGroupOpRequest(groupId: groupId, requestId: requestId, kind: kind)
            return
        case .settings(let pairs):
            for p in pairs where p.key == AccountSync.SettingKey.defaultReadReceipts.rawValue {
                let enabled = p.value == 1
                if state.defaultReadReceiptsEnabled != enabled {
                    state.defaultReadReceiptsEnabled = enabled
                    Storage.upsertSettings(state)
                }
            }
        }
        if applied, let key = sync.lastWriterKey { Storage.setSyncStamp(key, stampMs) }
    }

    /// The chat was emptied on the other device at `cutoff`: rows up to then go (a
    /// message that arrived here after that moment stays).
    @MainActor
    private func clearChatFromSibling(_ scope: SiblingScope, upTo cutoff: Date) {
        switch scope {
        case .contact(let id):
            guard let idx = contactIndex(forIdentity: id) else { return }
            // A row whose deletion cannot be stored stays, here and on disk.
            let gone = state.contacts[idx].log.filter { $0.timestamp <= cutoff && Storage.deleteMessage(id: $0.id) }
            let goneIds = Set(gone.map(\.id))
            state.contacts[idx].log.removeAll { goneIds.contains($0.id) }
            for row in gone {
                if let a = row.attachment { eraseAttachmentFile(of: a) }
            }
            state.contacts[idx].lastMessageAt = state.contacts[idx].log.last?.timestamp
            state.contacts[idx].lastSeenAt = AccountSyncRules.lastSeenAfterClear(held: state.contacts[idx].lastSeenAt, cutoff: cutoff, now: Date())
            Storage.upsertContact(state.contacts[idx])
        case .group(let gid):
            guard let gIdx = groupIndex(forId: gid) else { return }
            let gone = state.groups[gIdx].log.filter { $0.timestamp <= cutoff && Storage.deleteMessage(id: $0.id) }
            let goneIds = Set(gone.map(\.id))
            state.groups[gIdx].log.removeAll { goneIds.contains($0.id) }
            for row in gone {
                if let a = row.attachment { eraseAttachmentFile(of: a) }
            }
            state.groups[gIdx].lastMessageAt = state.groups[gIdx].log.last?.timestamp
            state.groups[gIdx].lastSeenAt = AccountSyncRules.lastSeenAfterClear(held: state.groups[gIdx].lastSeenAt, cutoff: cutoff, now: Date())
            Storage.upsertGroup(state.groups[gIdx])
        }
        refreshAppBadge()
    }

    /// "Delete for me" on the other device: the same message goes here.
    @MainActor
    private func removeMessageFromSibling(_ scope: SiblingScope, reference: Data) {
        func position(in log: [PersistedMessage]) -> Int? {
            log.firstIndex { $0.kind != .system && MessageActionRules.references(of: $0).contains(reference) }
        }
        switch scope {
        case .contact(let id):
            guard let idx = contactIndex(forIdentity: id), let pos = position(in: state.contacts[idx].log) else { return }
            guard Storage.deleteMessage(id: state.contacts[idx].log[pos].id) else { return }
            let removed = state.contacts[idx].log.remove(at: pos)
            if let a = removed.attachment { eraseAttachmentFile(of: a) }
        case .group(let gid):
            guard let gIdx = groupIndex(forId: gid), let pos = position(in: state.groups[gIdx].log) else { return }
            guard Storage.deleteMessage(id: state.groups[gIdx].log[pos].id) else { return }
            let removed = state.groups[gIdx].log.remove(at: pos)
            if let a = removed.attachment { eraseAttachmentFile(of: a) }
        }
        refreshAppBadge()
    }

    /// A contact added on the other device: the same contact here, with its own
    /// sessions (every device has its own, 11.9). The device list the other device
    /// holds for the contact is adopted if its signatures verify.
    @MainActor
    private func addContactFromSibling(identity: Data, source: ContactSource, addedAtMillis: UInt64, name: String, listWire: Data) {
        guard let session, let own = myIdentityPublicCached, identity != own, identity.count == AccountSync.identityLength,
              !isIdentityBlocked(identity), contactIndex(forIdentity: identity) == nil else { return }
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let added = Date(timeIntervalSince1970: TimeInterval(min(addedAtMillis, UInt64(Date().timeIntervalSince1970 * 1000))) / 1000)
        let contact = Contact(identityPub: identity, displayName: trimmed.isEmpty ? Contact.defaultName(for: identity) : trimmed, addedAt: added, addedVia: source)
        state.contacts.append(contact)
        try? session.registerPeer(peerIdentity: identity)
        Storage.upsertContact(contact)
        if !listWire.isEmpty, SignedDeviceList.decode(listWire) != nil {
            try? session.applyDeviceList(owner: identity, signed: listWire)
            syncDeviceListFromCore(owner: identity)
        }
        if let idx = contactIndex(forIdentity: identity) { appendSystem(AccountSyncRules.siblingAddedRowText(), to: idx) }
        persistSession()
        refreshAppBadge()
        if let idx = contactIndex(forIdentity: identity), relayState == .connected {
            establishSessionsAfterLinking(forContactAt: idx)
        }
    }

    @MainActor
    @discardableResult
    private func applyContactChange(_ s: AccountSync.ContactState) -> Bool {
        guard AccountSyncRules.contactChangeValid(ttlSeconds: s.ttlSeconds, isContact: contactIndex(forIdentity: s.identity) != nil),
              let idx = contactIndex(forIdentity: s.identity) else { return false }
        let name = s.name.trimmingCharacters(in: .whitespacesAndNewlines)
        if !name.isEmpty { state.contacts[idx].displayName = name }
        // verifiedAt and mutedAt are read and dropped: verification is a comparison made on this device, and the
        // mute is per device (the Rust client core never took either). Senders still write their own values.
        state.contacts[idx].ttlSeconds = s.ttlSeconds
        state.contacts[idx].readReceiptsMode = Self.receiptsMode(s.receiptsMode)
        Storage.upsertContact(state.contacts[idx])
        refreshAppBadge()
        return true
    }
}
