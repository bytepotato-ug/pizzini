import Foundation

// MARK: - Orchestration as pure functions

/// What a received action, a received row and a local send do, over a message log, the ledger and the outbox
/// entries (docs/PROTOCOL.md 11.7, rules 9, 10 and the sender behavior). This was inline in
/// `ChatStore+MessageActions.swift`, tied to the store's state and to persistence; it is extracted here WITHOUT a change
/// of behavior so the golden vectors for the shared Rust client core (`client-core/src/actions.rs`) run the real code
/// (`MessageActionRulesGoldenVectorTests`). `ChatStore` calls these and then persists what they report.
enum MessageActionFlow {
    // MARK: Receiving an action

    /// Settle the ledger after a peer's action was applied (or not): a delete leaves a tombstone, an edit or delete
    /// whose target is not here yet is kept until the target arrives. `log` is the log AFTER the action. Returns
    /// whether the ledger changed.
    @discardableResult
    static func recordPeerAction(
        _ action: MessageAction, result: MessageActionResult, log: [PersistedMessage],
        scope: Data, author: Data, sentAt: Date, now: Date, queueTTL: TimeInterval,
        ledger: inout MessageActionLedger,
    ) -> Bool {
        // Something that is already here under that reference (even by
        // another author) is not "still to arrive".
        func exists(_ target: Data) -> Bool {
            MessageActionRules.locate(target: target, in: log, where: { _ in true }) != nil
        }
        switch (action, result.outcome) {
        case (.deleteForEveryone, .applied):
            guard let id = result.changedRowId, let row = log.first(where: { $0.id == id }) else { return false }
            var refs = MessageActionRules.references(of: row)
            if let a = result.removedAttachment?.attachmentId { refs.append(a) }
            ledger.addTombstones(scope: scope, refs: refs, author: author, now: now, queueTTL: queueTTL)
            return true
        case (.edit(let target, let text), .ignored(.unknownTarget)) where !exists(target):
            return ledger.addPending(
                scope: scope, target: target, author: author, kind: .edit, text: text,
                sentAt: sentAt, now: now, queueTTL: queueTTL,
            )
        case (.deleteForEveryone(let target), .ignored(.unknownTarget)) where !exists(target):
            return ledger.addPending(
                scope: scope, target: target, author: author, kind: .delete, text: nil,
                sentAt: sentAt, now: now, queueTTL: queueTTL,
            )
        default:
            return false
        }
    }

    struct PeerActionOutcome {
        var result: MessageActionResult
        var ledgerChanged: Bool
    }

    /// A received edit, delete or reaction from the authenticated sender `author`. `sentAt` is the sender's time
    /// already clamped to the arrival time (`messageActionTime`); nil (a group action without a stamp) counts as `now`
    /// for a waiting action. The acknowledgement does not depend on the outcome.
    static func receivePeerAction(
        _ action: MessageAction, log: inout [PersistedMessage], ledger: inout MessageActionLedger,
        scope: Data, author: Data, inGroup: Bool, sentAt: Date?, now: Date, queueTTL: TimeInterval,
    ) -> PeerActionOutcome {
        let result = MessageActionRules.apply(
            action, to: &log, actor: .peer(identity: author, inGroup: inGroup), now: now, sentAt: sentAt,
        )
        let changed = recordPeerAction(
            action, result: result, log: log, scope: scope, author: author,
            sentAt: sentAt ?? now, now: now, queueTTL: queueTTL, ledger: &ledger,
        )
        return PeerActionOutcome(result: result, ledgerChanged: changed)
    }

    // MARK: Receiving a row

    /// A new inbound content row (text, reply, attachment) is in `log`: apply the edits and the delete that reached us
    /// before it did. Authorship and the 48 hour window are checked by the same rules as a live action. In a group
    /// the author is the row's sender; 1:1 it is the contact (`scope`).
    static func applyPending(
        forNewRowId rowId: UUID, log: inout [PersistedMessage], ledger: inout MessageActionLedger,
        scope: Data, inGroup: Bool, now: Date, queueTTL: TimeInterval,
    ) -> [MessageActionResult] {
        guard let row = log.first(where: { $0.id == rowId }) else { return [] }
        let author: Data
        if inGroup {
            guard let a = row.senderPeerId else { return [] }
            author = a
        } else {
            author = scope
        }
        let waiting = ledger.takePending(
            scope: scope, author: author, references: MessageActionRules.references(of: row), now: now,
        )
        var results: [MessageActionResult] = []
        for w in waiting {
            let action: MessageAction = w.kind == .edit
                ? .edit(target: w.target, text: w.text ?? "")
                : .deleteForEveryone(target: w.target)
            let result = MessageActionRules.apply(
                action, to: &log, actor: .peer(identity: author, inGroup: inGroup), now: now, sentAt: w.sentAt,
            )
            if case .deleteForEveryone = action, result.outcome == .applied {
                recordPeerAction(
                    action, result: result, log: log, scope: scope, author: author,
                    sentAt: w.sentAt, now: now, queueTTL: queueTTL, ledger: &ledger,
                )
            }
            results.append(result)
        }
        return results
    }

    struct RowArrival {
        /// Dropped by a tombstone: no row was created.
        var dropped: Bool
        var results: [MessageActionResult]
    }

    /// The arrival of an inbound text, reply or attachment row: an inbound row whose reference is tombstoned for the
    /// same author in the same chat creates no row (the retransmission of a deleted message); otherwise it is
    /// appended and the waiting actions are applied.
    static func receiveRow(
        _ row: PersistedMessage, log: inout [PersistedMessage], ledger: inout MessageActionLedger,
        scope: Data, inGroup: Bool, now: Date, queueTTL: TimeInterval,
    ) -> RowArrival {
        let author: Data? = inGroup ? row.senderPeerId : scope
        if let author, ledger.isTombstoned(
            scope: scope, refs: MessageActionRules.references(of: row), author: author, now: now,
        ) {
            return RowArrival(dropped: true, results: [])
        }
        log.append(row)
        let results = applyPending(
            forNewRowId: row.id, log: &log, ledger: &ledger, scope: scope, inGroup: inGroup, now: now, queueTTL: queueTTL,
        )
        return RowArrival(dropped: false, results: results)
    }

    // MARK: Sending an action

    enum ActionClass: String { case edit, delete, reaction }

    static func actionKey(_ scope: Data, _ cls: ActionClass, _ target: Data) -> String {
        scope.map { String(format: "%02x", $0) }.joined() + "|" + cls.rawValue + "|"
            + target.map { String(format: "%02x", $0) }.joined()
    }

    /// The key under which the new action is remembered, and the keys of the earlier actions it supersedes (a delete
    /// also supersedes a pending edit). Pure: nothing is withdrawn until the new action has been handed to the transport.
    static func supersededActionKeys(_ action: MessageAction, scope: Data, target: Data) -> (own: String?, withdraw: [String]) {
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

    /// Withdraw an earlier, not yet acknowledged action of the same class on the same target from the outbox, so a
    /// delayed retry cannot overtake its successor. Returns the removed outbox id (the caller deletes it from storage).
    static func withdrawPendingAction(
        _ key: String, tracker: inout [String: Data], entries: inout [Data: OutboxEntry],
    ) -> Data? {
        guard let old = tracker.removeValue(forKey: key),
              let entry = entries[old],
              entry.deliveredAt == nil, entry.failedAt == nil
        else { return nil }
        entries.removeValue(forKey: old)
        return old
    }

    /// Forget bookkeeping for actions whose outbox entry is gone, delivered or failed.
    static func prunePendingActionEntries(tracker: inout [String: Data], entries: [Data: OutboxEntry]) {
        tracker = tracker.filter { _, id in
            guard let e = entries[id] else { return false }
            return e.deliveredAt == nil && e.failedAt == nil
        }
    }

    /// A local action BEFORE anything goes on the wire: its stamp (never earlier than my previous action on the same
    /// target), the codec, and the same rules as a received action with the local user as author, on a copy of the
    /// log. Nil: refuse ("Couldn't change this message").
    static func planLocal(_ action: MessageAction, log: [PersistedMessage], now: Date) -> (when: Date, stampMs: UInt64)? {
        let when = MessageActionRules.localActionTime(action, in: log, now: now)
        let stamp = messageActionStamp(when)
        guard (try? MessageActionCodec.encodeInner(action, sentAtMs: stamp)) != nil else { return nil }
        var probe = log
        guard MessageActionRules.apply(action, to: &probe, actor: .local, now: when).outcome == .applied else { return nil }
        return (when, stamp)
    }

    /// After the action was handed to the transport as outbox entry `messageId`: withdraw its predecessors, remember it
    /// (`track`, 1:1 only: group actions are not acknowledged), apply it to my own row. Returns the result and the
    /// outbox ids withdrawn.
    static func commitLocal(
        _ action: MessageAction, log: inout [PersistedMessage], tracker: inout [String: Data],
        entries: inout [Data: OutboxEntry], scope: Data, messageId: Data, when: Date, track: Bool,
    ) -> (result: MessageActionResult, withdrawn: [Data]) {
        var withdrawn: [Data] = []
        if track {
            let keys = supersededActionKeys(action, scope: scope, target: action.target)
            for k in keys.withdraw where k != keys.own {
                if let id = withdrawPendingAction(k, tracker: &tracker, entries: &entries) { withdrawn.append(id) }
            }
            if let own = keys.own {
                if let id = withdrawPendingAction(own, tracker: &tracker, entries: &entries) { withdrawn.append(id) }
                tracker[own] = messageId
            }
            prunePendingActionEntries(tracker: &tracker, entries: entries)
        }
        let result = MessageActionRules.apply(action, to: &log, actor: .local, now: when)
        return (result, withdrawn)
    }

    /// If the original message (or its attachment chunks) is still unacknowledged in the outbox, cancel it instead of
    /// letting it arrive after its own deletion. `row` is the row as it was BEFORE the delete. Returns the removed ids.
    static func withdrawUndeliveredOriginal(of row: PersistedMessage, entries: inout [Data: OutboxEntry]) -> [Data] {
        let ids = entries.values.filter { e in
            e.deliveredAt == nil && (
                (row.messageId != nil && e.messageId == row.messageId)
                    || (row.groupMessageId != nil && e.groupMessageId == row.groupMessageId)
                    || (row.attachment != nil && e.attachmentId == row.attachment?.attachmentId)
            )
        }.map(\.messageId)
        for id in ids { entries.removeValue(forKey: id) }
        return ids
    }
}
