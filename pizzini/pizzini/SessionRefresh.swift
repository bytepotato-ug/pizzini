import Foundation

/// Rules for the session refresh (docs/DEVICES-AND-BACKUP.md section 1,
/// docs/PROTOCOL.md 11.8). Pure so the limits can be tested without a store.
///
/// A refresh is started when the inner ratchet fails for an envelope whose
/// outer sealed-sender layer verified a known, unblocked contact. It costs the
/// peer one one-time pre-key and one ML-KEM pre-key per request, so it is
/// limited per contact: at most one attempt per 10 minutes and three per day.
/// Attempts are persisted (`session_refresh_log`) so a relaunch does not reset
/// the budget.
nonisolated enum SessionRefreshPolicy {
    /// Minimum spacing between two attempts for the same contact.
    static let minimumInterval: TimeInterval = 10 * 60
    /// Window for the daily cap.
    static let dayWindow: TimeInterval = 24 * 60 * 60
    /// Attempts allowed per contact inside `dayWindow`.
    static let maximumPerDay = 3
    /// How long a started refresh waits for the peer's bundle before the
    /// pending marker is dropped (the attempt stays counted).
    static let bundleWaitLimit: TimeInterval = 5 * 60
    /// At most one "session renewed" row per contact in this interval when
    /// refreshes arrive from the peer, so a peer cannot flood the chat.
    static let incomingRowInterval: TimeInterval = 10 * 60

    enum Decision: Equatable {
        case allow
        /// The last attempt is less than `minimumInterval` ago.
        case tooSoon
        /// `maximumPerDay` attempts already happened inside `dayWindow`.
        case dailyLimit
    }

    /// Decide whether another attempt may start now, given the timestamps of
    /// earlier attempts for this contact.
    static func decide(previousAttempts: [Date], now: Date) -> Decision {
        let recent = previousAttempts.filter { now.timeIntervalSince($0) < dayWindow }
        if recent.count >= maximumPerDay { return .dailyLimit }
        if let last = recent.max(), now.timeIntervalSince(last) < minimumInterval { return .tooSoon }
        return .allow
    }

    /// Whether the "session renewed" row for an incoming refresh may be shown.
    static func mayShowIncomingRow(previousRows: [Date], now: Date) -> Bool {
        guard let last = previousRows.max() else { return true }
        return now.timeIntervalSince(last) >= incomingRowInterval
    }

    /// The system row shown on both sides. It states that the safety number did
    /// not change: a refresh reuses the same identity keys.
    static func renewedRowText() -> String {
        String(
            localized: "The secure session was renewed. Messages sent in the last moments may be missing. Your safety number did not change.",
            comment: "System line shown in a one-to-one chat after the secure session with this contact was renewed automatically. It tells the user that a few recent messages may be missing and that the safety number is unchanged"
        )
    }
}

/// Receiver rule for an incoming `sessionRefresh` envelope (PROTOCOL.md 11.8).
nonisolated enum SessionRefreshReceiver {
    enum Outcome: Equatable {
        /// Arrived as a PreKey message with an empty body: the session was
        /// replaced by libsignal; show the row (rate limited).
        case sessionRenewed
        /// Arrived on an existing session (a plain ratchet message) or with a
        /// body: nothing to do.
        case ignored
    }

    static func outcome(payload: Data, wasPrekey: Bool) -> Outcome {
        (wasPrekey && payload.isEmpty) ? .sessionRenewed : .ignored
    }
}
