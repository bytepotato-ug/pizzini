import Foundation

/// Two small, bounded, persisted memories that make message actions
/// robust against delivery order and retransmission (docs/PROTOCOL.md
/// 11.7):
///
/// - **Tombstones**: the references (message id, group reference id,
///   attachment id) of a message that was deleted for everyone, per chat
///   and author. The sender re-encrypts retries of a message, and
///   `handleChatPayload` deliberately does not deduplicate on the message
///   id (F-PAIR-03), so a retry that overtakes the delete would otherwise
///   create a new visible row. An inbound content row whose reference is
///   tombstoned is dropped (and still acknowledged).
/// - **Pending actions**: an edit or a delete for everyone that arrived
///   before the message it is about. The three relays fan frames out, so
///   this order happens. The action is kept and applied when the target
///   arrives (authorship and ordering are checked then, by the same
///   rules as for a live action) and dropped when it expires. The
///   acknowledgement stays unconditional: it must not reveal what the
///   receiver holds.
///
/// Both lists are bounded in count and age, and live in the encrypted
/// database, so they are wiped with it. This type is pure; the store
/// persists it.
struct MessageActionLedger: Equatable, Sendable {
    /// Retention is the 48 hour action window plus the queue lifetime of a
    /// retry, never more than 7 days.
    static let maxRetention: TimeInterval = 7 * 24 * 60 * 60
    static let maxTombstones = 2000
    /// Per chat AND author: one member of a group cannot push another
    /// member's entries out by deleting a lot of messages.
    static let maxTombstonesPerAuthor = 200
    static let maxPending = 128
    static let maxPendingPerAuthor = 16

    static func retention(queueTTL: TimeInterval) -> TimeInterval {
        min(maxRetention, MessageActionLimits.editDeleteWindow + max(0, queueTTL))
    }

    struct Tombstone: Equatable, Sendable {
        /// 33-byte contact identity (1:1) or the group id.
        let scope: Data
        /// A 16-byte reference of the deleted message.
        let ref: Data
        /// The authenticated sender whose message it was.
        let author: Data
        let expiresAt: Date
    }

    struct Pending: Equatable, Sendable {
        enum Kind: Int, Sendable { case edit = 1, delete = 2 }
        let scope: Data
        let target: Data
        let author: Data
        let kind: Kind
        /// New text of an edit; nil for a delete.
        let text: String?
        /// The sender's time of the action, already clamped to the arrival time.
        let sentAt: Date
        let expiresAt: Date
    }

    private(set) var tombstones: [Tombstone] = []
    private(set) var pending: [Pending] = []

    init(tombstones: [Tombstone] = [], pending: [Pending] = []) {
        self.tombstones = tombstones
        self.pending = pending
    }

    // MARK: Expiry

    /// Drop expired entries. Returns whether anything changed.
    @discardableResult
    mutating func prune(now: Date) -> Bool {
        let t = tombstones.count, p = pending.count
        tombstones.removeAll { $0.expiresAt <= now }
        pending.removeAll { $0.expiresAt <= now }
        return t != tombstones.count || p != pending.count
    }

    // MARK: Tombstones

    func isTombstoned(scope: Data, ref: Data, author: Data, now: Date) -> Bool {
        tombstones.contains {
            $0.scope == scope && $0.ref == ref && $0.author == author && $0.expiresAt > now
        }
    }

    func isTombstoned(scope: Data, refs: [Data], author: Data, now: Date) -> Bool {
        refs.contains { isTombstoned(scope: scope, ref: $0, author: author, now: now) }
    }

    mutating func addTombstones(scope: Data, refs: [Data], author: Data, now: Date, queueTTL: TimeInterval) {
        let expires = now.addingTimeInterval(Self.retention(queueTTL: queueTTL))
        for ref in Set(refs) where ref.count == MessageActionLimits.targetLength {
            tombstones.removeAll { $0.scope == scope && $0.ref == ref && $0.author == author }
            tombstones.append(Tombstone(scope: scope, ref: ref, author: author, expiresAt: expires))
        }
        enforceTombstoneCaps(scope: scope, author: author)
        // A tombstoned target never needs a pending action.
        pending.removeAll { $0.scope == scope && $0.author == author && refs.contains($0.target) }
    }

    private mutating func enforceTombstoneCaps(scope: Data, author: Data) {
        let mine = tombstones.filter { $0.scope == scope && $0.author == author }
        if mine.count > Self.maxTombstonesPerAuthor {
            let drop = Set(mine.sorted { $0.expiresAt < $1.expiresAt }
                .prefix(mine.count - Self.maxTombstonesPerAuthor).map(\.ref))
            tombstones.removeAll { $0.scope == scope && $0.author == author && drop.contains($0.ref) }
        }
        if tombstones.count > Self.maxTombstones {
            tombstones.sort { $0.expiresAt < $1.expiresAt }
            tombstones.removeFirst(tombstones.count - Self.maxTombstones)
        }
    }

    // MARK: Pending actions

    /// Remember an edit or delete whose target is not here yet. Returns
    /// whether it was kept (it is not when the target is tombstoned, when
    /// a newer or stronger action for the same target is already waiting,
    /// or when the payload is not acceptable).
    @discardableResult
    mutating func addPending(
        scope: Data, target: Data, author: Data, kind: Pending.Kind, text: String?,
        sentAt: Date, now: Date, queueTTL: TimeInterval,
    ) -> Bool {
        guard target.count == MessageActionLimits.targetLength else { return false }
        if isTombstoned(scope: scope, ref: target, author: author, now: now) { return false }
        if kind == .edit {
            guard let text, Data(text.utf8).count <= MessageActionLimits.maxTextBytes else { return false }
        }
        let same: (Pending) -> Bool = { $0.scope == scope && $0.target == target && $0.author == author }
        // A waiting delete beats any edit. A newer edit replaces an older one.
        if kind == .edit, pending.contains(where: { same($0) && $0.kind == .delete }) { return false }
        if let old = pending.first(where: { same($0) && $0.kind == kind }), old.sentAt > sentAt { return false }
        pending.removeAll { same($0) && ($0.kind == kind || kind == .delete) }
        pending.append(Pending(
            scope: scope, target: target, author: author, kind: kind,
            text: kind == .edit ? text : nil, sentAt: sentAt,
            expiresAt: now.addingTimeInterval(Self.retention(queueTTL: queueTTL)),
        ))
        let mine = pending.filter { $0.scope == scope && $0.author == author }
        if mine.count > Self.maxPendingPerAuthor {
            let victims = mine.sorted { $0.expiresAt < $1.expiresAt }
                .prefix(mine.count - Self.maxPendingPerAuthor)
            for v in victims { if let i = pending.firstIndex(of: v) { pending.remove(at: i) } }
        }
        if pending.count > Self.maxPending {
            pending.sort { $0.expiresAt < $1.expiresAt }
            pending.removeFirst(pending.count - Self.maxPending)
        }
        return true
    }

    /// Remove and return the waiting actions that name one of `references`
    /// and were sent by `author`, oldest first (a delete sorts last).
    mutating func takePending(scope: Data, author: Data, references: [Data], now: Date) -> [Pending] {
        let hits = pending.filter {
            $0.scope == scope && $0.author == author && $0.expiresAt > now && references.contains($0.target)
        }
        guard !hits.isEmpty else { return [] }
        pending.removeAll { p in hits.contains(p) }
        return hits.sorted {
            if $0.kind != $1.kind { return $0.kind.rawValue < $1.kind.rawValue }
            return $0.sentAt < $1.sentAt
        }
    }

    /// Forget everything about one chat (the chat was removed).
    mutating func removeScope(_ scope: Data) {
        tombstones.removeAll { $0.scope == scope }
        pending.removeAll { $0.scope == scope }
    }
}
