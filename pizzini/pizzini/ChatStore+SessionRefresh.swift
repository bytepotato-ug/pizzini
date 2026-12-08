import Foundation
import PizziniCryptoCore

/// A refresh we started and are waiting on the peer's bundle for.
nonisolated struct PendingSessionRefresh: Equatable {
    var startedAt: Date
    /// After a restore or a device transfer the peer also needs a fresh
    /// delivery-token chain from us; ship it right after the refresh message.
    var reshipChain: Bool
}

/// Session refresh (docs/DEVICES-AND-BACKUP.md section 1, PROTOCOL.md 11.8).
///
/// Flow on the side that could not decrypt (A) towards its contact (B):
///  1. A's ratchet decrypt fails for an envelope whose outer layer verified B
///     (`CryptoCoreError.ratchetFailure`). B must be a known, unblocked contact.
///  2. Rate limit (persisted): 1 attempt per 10 minutes, 3 per day, per contact.
///  3. A sends BUNDLE_REQUEST (with hashcash) and remembers the attempt as pending.
///  4. B's bundle arrives: A runs `initiateSession` even though a session exists
///     (libsignal archives the old one) and sends one `sessionRefresh` envelope
///     (empty body) as a PreKey message on the no-token chain-seed frame.
///  5. B's libsignal replaces its session when it processes the PreKey message;
///     B shows the system row. A shows the same row when it sent the refresh.
extension ChatStore {
    enum SessionRefreshStart: Equatable {
        case started
        case alreadyPending
        case notEligible
        case rateLimited(SessionRefreshPolicy.Decision)
    }

    /// Entry point for a ratchet failure. Silent for blocked and unknown
    /// contacts: nothing is revealed to a stranger and no state changes.
    @MainActor
    func handleRatchetFailure(peer: Data) {
        guard !isIdentityBlocked(peer), let idx = contactIndex(forIdentity: peer) else { return }
        _ = startSessionRefresh(forContactAt: idx, reshipChain: false)
    }

    /// Start a refresh for the contact at `idx` if eligible and within the
    /// rate limits. Also used for the proactive refresh after a restore.
    @MainActor
    @discardableResult
    func startSessionRefresh(forContactAt idx: Int, reshipChain: Bool, now: Date = Date(), forced: Bool = false) -> SessionRefreshStart {
        guard idx >= 0, idx < state.contacts.count else { return .notEligible }
        let peer = state.contacts[idx].identityPub
        guard !isIdentityBlocked(peer), session != nil, let store = SQLiteStorage.shared else { return .notEligible }
        if !forced, let pending = pendingSessionRefresh[peer],
           now.timeIntervalSince(pending.startedAt) < SessionRefreshPolicy.bundleWaitLimit {
            return .alreadyPending
        }
        let attempts = (try? store.sessionRefreshLog(
            peer: peer,
            kind: .initiated,
            since: now.addingTimeInterval(-SessionRefreshPolicy.dayWindow),
        )) ?? []
        let decision = SessionRefreshPolicy.decide(previousAttempts: attempts, now: now)
        // A refresh the user asked for by pairing in person is not held back by the budget (it is still recorded).
        guard decision == .allow || forced else {
            diagLog("refresh", "session refresh for \(short(peer)) not started: \(decision)")
            return .rateLimited(decision)
        }
        do {
            try store.recordSessionRefreshLog(peer: peer, kind: .initiated, at: now)
        } catch {
            // Without a durable record the limit could be bypassed by a
            // relaunch loop; fail closed.
            diagLog("refresh", "session refresh aborted: could not record attempt")
            return .notEligible
        }
        pendingSessionRefresh[peer] = PendingSessionRefresh(startedAt: now, reshipChain: reshipChain)
        diagLog("refresh", "session refresh started for \(short(peer))")
        requestBundleWithHashcash(fromPeer: peer)
        return .started
    }

    /// Remove and return the pending refresh for `peer` if it is still fresh.
    @MainActor
    func consumePendingSessionRefresh(forPeer peer: Data, now: Date = Date()) -> PendingSessionRefresh? {
        guard let pending = pendingSessionRefresh.removeValue(forKey: peer) else { return nil }
        return now.timeIntervalSince(pending.startedAt) < SessionRefreshPolicy.bundleWaitLimit ? pending : nil
    }

    /// A refresh whose bundle never came (the contact's 6 hour bundle
    /// cooldown swallowed the request, typical for a restore on the day of
    /// pairing) is finished by the next bundle of that contact, as long as
    /// there is still no session and an attempt towards it is less than a day
    /// old (PROTOCOL.md 11.8, step 3). Without this, the next bundle builds a
    /// session on our side only and the contact never learns its own is gone.
    @MainActor
    func unfinishedSessionRefresh(forContactAt idx: Int, now: Date = Date()) -> PendingSessionRefresh? {
        guard idx >= 0, idx < state.contacts.count, !state.contacts[idx].sessionEstablished,
              let store = SQLiteStorage.shared else { return nil }
        let attempts = (try? store.sessionRefreshLog(
            peer: state.contacts[idx].identityPub,
            kind: .initiated,
            since: now.addingTimeInterval(-SessionRefreshPolicy.dayWindow),
        )) ?? []
        return attempts.isEmpty ? nil : PendingSessionRefresh(startedAt: now, reshipChain: true)
    }

    /// Step 4: the new session exists locally; send the refresh as a PreKey
    /// message and show the system row. Fail-closed: the ratchet advanced in
    /// `encryptSealed`, so nothing goes on the wire unless it was persisted.
    @MainActor
    func sendSessionRefresh(toPeer peer: Data, reshipChain: Bool) {
        guard let session, let idx = contactIndex(forIdentity: peer), !isIdentityBlocked(peer) else { return }
        let inner = Data([RelayClient.InnerEnvelopeKind.sessionRefresh.rawValue])
        let sealed: Data
        do {
            sealed = try session.encryptSealed(peer: peer, messageId: Self.makeMessageId(), plaintext: inner)
        } catch {
            diagLog("refresh", "sessionRefresh encrypt failed")
            return
        }
        guard persistSession() else {
            diagLog("refresh", "sessionRefresh ABORTED: session persist failed, nothing sent")
            return
        }
        broadcastToRelays { $0.sendChainSeedFrame(toPeer: peer, sealedCiphertext: sealed) }
        appendSystem(SessionRefreshPolicy.renewedRowText(), to: idx)
        diagLog("refresh", "sessionRefresh sent to \(short(peer))")
        if reshipChain, let relay = readyRelays.first {
            reshipDeliveryChain(toPeer: peer, via: relay)
        }
    }

    /// Receiver rule (PROTOCOL.md 11.8): only a PreKey message with an empty body
    /// counts. libsignal has already replaced the session when it processed the
    /// PreKey message; this only records the fact and shows the row, at most
    /// once per 10 minutes per contact.
    @MainActor
    func handleSessionRefreshEnvelope(payload: Data, wasPrekey: Bool, contactIdx idx: Int, now: Date = Date()) {
        guard SessionRefreshReceiver.outcome(payload: payload, wasPrekey: wasPrekey) == .sessionRenewed else {
            diagLog("refresh", "sessionRefresh ignored (not a PreKey message or non-empty body)")
            return
        }
        let peer = state.contacts[idx].identityPub
        let servedChainBefore = state.contacts[idx].lastChainServedAt != nil
        state.contacts[idx].sessionEstablished = true
        Storage.upsertContact(state.contacts[idx])
        // A chain we served before this refresh was sealed with the session the
        // peer lost (after a restore it has none at all): it cannot read it and
        // has nothing to send to us with. Serve a fresh one under the new
        // session, past the cooldown. Bounded by the session replacement gate,
        // which a contact passes once per bundle we served it.
        if servedChainBefore, let relay = readyRelays.first {
            reshipDeliveryChain(toPeer: peer, via: relay)
        }
        guard let store = SQLiteStorage.shared else { return }
        let rows = (try? store.sessionRefreshLog(
            peer: peer,
            kind: .rowShown,
            since: now.addingTimeInterval(-SessionRefreshPolicy.incomingRowInterval),
        )) ?? []
        guard SessionRefreshPolicy.mayShowIncomingRow(previousRows: rows, now: now) else { return }
        try? store.recordSessionRefreshLog(peer: peer, kind: .rowShown, at: now)
        appendSystem(SessionRefreshPolicy.renewedRowText(), to: idx)
    }
}
