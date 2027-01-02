import Foundation
import PizziniCryptoCore

/// A relay refused this account's HELLO because it remembers a different post-quantum identity for it, or because it requires
/// one this device does not have yet (docs/PROTOCOL.md 7.14.5a).
///
/// What the user needs: what happened, what it means, when it resolves, and that other relays may still work, in a calm
/// voice and without a retry loop. The relay forgets the identity by itself after at most seven days without a connection from
/// it, so the app waits an hour between attempts (a manual "Reconnect now" still tries at once).
struct PQRefusal: Equatable, Sendable {
    /// 1 another identity is pinned, 2 a HELLO without one for a pinned account, 3 the relay's table is full, 4 the relay
    /// requires this account's post-quantum identity and this device has none yet (waiting does not help, the retry stays slow).
    let reason: UInt8
    /// Whole days until the relay forgets the pinned identity if it stops connecting; 0 when unknown.
    let days: UInt8
}

extension ChatStore {
    /// How long a silent per-relay retry waits after a refusal. The pin lapses with time, not with retries.
    nonisolated static let pqRefusalRetryDelay: TimeInterval = 3600

    /// The calm explanation shown in Settings, Relays for a relay that refused this account.
    static func pqRefusalText(_ refusal: PQRefusal) -> String {
        if refusal.reason == 4 {
            return String(localized: "This relay needs this account's post-quantum identity. This device does not have it yet.", comment: "Detail text of an expanded relay row in Settings, Relays when the relay refuses a device that has no post-quantum identity for this account yet")
        }
        if refusal.reason == 3 {
            return String(localized: "This relay can't accept another post-quantum identity right now. Your other relays may still work. Pizzini tries again about once an hour.", comment: "Detail text of an expanded relay row in Settings, Relays when the relay's table of post-quantum identities is full")
        }
        if refusal.days > 0 {
            let days = String(localized: "\(Int(refusal.days)) days", comment: "Number of days, shown inside the explanation of a relay that remembers a different post-quantum identity. Needs singular and plural forms")
            return String(localized: "This relay remembers a different post-quantum identity for this account. That can happen after restoring an older backup or reinstalling. The relay forgets it by itself in about \(days) if that identity does not connect again, and then this account connects normally. Your other relays may still work. Pizzini tries again about once an hour.", comment: "Detail text of an expanded relay row in Settings, Relays. The placeholder is a number of days with its unit")
        }
        return String(localized: "This relay remembers a different post-quantum identity for this account, for example after restoring an older backup. It forgets it by itself after a few days without a connection from that identity. Your other relays may still work. Pizzini tries again about once an hour.", comment: "Detail text of an expanded relay row in Settings, Relays")
    }

    /// Short badge text for such a relay (Settings, Relays and Diagnostics).
    static var pqRefusalBadge: String {
        String(localized: "needs attention", comment: "Short status next to a relay in Settings, Relays and Diagnostics when the relay remembers a different post-quantum identity for this account")
    }

    /// Mirror the refusal of `client` (if its last connection ended with one) into `pqRefusals`, and clear it once the relay
    /// connects. Returns true when the host is refused, so the caller can slow its retry down.
    @discardableResult
    func notePQRefusal(client: RelayClient, host: String, state: RelayClient.State) -> Bool {
        if case .connected = state {
            pqRefusals.removeValue(forKey: host)
            return false
        }
        if let r = client.pqRefusal {
            pqRefusals[host] = PQRefusal(reason: r.reason, days: r.days)
            return true
        }
        // Failed for another reason (the network): the refusal no longer explains the state.
        if case .failed = state { pqRefusals.removeValue(forKey: host) }
        return false
    }
}
