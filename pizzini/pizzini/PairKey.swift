import Foundation
import PizziniCryptoCore

/// The pair key ("continuity key") of two accounts, host side (docs/PROTOCOL.md 11.10).
///
/// The crypto core does the work. Both accounts exchange a 32 byte contribution inside their PQ protected session; once a
/// contact has proven that it holds the resulting key (a valid key confirmation), every PreKey message from it must carry
/// an initiation tag and every bundle it serves a bundle tag. A new session or bundle without them is refused, whatever
/// the served-bundle window of the session replacement guard says. The key is state in the libsignal store snapshot, so it
/// travels in backups, transfers and the provisioning of a linked device by itself.
///
/// What is left to the host, and lives here:
///  - for a contact in this state the banner must not offer "accept": a thief of the identity key passes a safety number
///    check, and so does the contact's QR card. The way back is a PAIRING CODE (`RepairCode`): our card behind a fresh secret,
///    shown on one phone and scanned by the other in person. The scan adopts no session that was held before (it proves who
///    stands in front of the user, not who made a held PreKey message): it makes a new key from the secret, drops everything
///    held from that contact and asks for a new session that must carry a tag under the new key
///    (`ChatStore.pairAgain(withCode:)`);
///  - a refused bundle leaves no frame to hold, so the refusal is remembered here, for the banner and for one row.
/// `client-core/src/messenger.rs` (`needs_pair_again`, `pair_again`) is the port; the vectors in
/// `client-core/tests/vectors/client_pair.json` pin both.
nonisolated enum PairKeyPolicy {
    /// A refusal keeps the banner up this long (the same as held frames, `SessionReplacementPolicy.holdLifetime`).
    static let refusalLifetime: TimeInterval = SessionReplacementPolicy.holdLifetime
    /// At most one row about a refused bundle per contact in this interval.
    static let noticeInterval: TimeInterval = SessionReplacementPolicy.noticeInterval

    /// `status` is `Session.pairStatus` (2: the contact proved it holds the key). The user is sent to the QR scan when a
    /// new session of that contact is held, or a bundle of it was refused lately.
    static func needsPairAgain(status: Int, hasHeldSession: Bool, lastRefusal: Date?, now: Date) -> Bool {
        guard status == 2 else { return false }
        if hasHeldSession { return true }
        guard let last = lastRefusal else { return false }
        return now.timeIntervalSince(last) < refusalLifetime
    }

    /// `lastNotice` is when the previous row about a refused bundle was shown for this contact.
    static func mayShowRefusalNotice(lastNotice: Date?, now: Date) -> Bool {
        guard let last = lastNotice else { return true }
        return now.timeIntervalSince(last) >= noticeInterval
    }

    static func refusedRowText() -> String {
        String(
            localized: "This contact could not prove it is the same person. Their new secure session is refused and your current one stays in place. If they reinstalled the app, scan their code again in person.",
            comment: "System line shown in a one-to-one chat when the contact's app answered a request for a new secure session without the proof that only the real contact can give (for example after a reinstall), and the app refused it. The user is told the old session stays and to scan the contact's QR code again in person"
        )
    }

    static func pairedAgainRowText() -> String {
        String(
            localized: "You paired with this contact again in person.",
            comment: "System line shown in a one-to-one chat after the user scanned the contact's QR code again in person to replace a secure session that could not be proven"
        )
    }
}

/// The text of a pairing code (docs/PROTOCOL.md 11.10, "Re-pairing"): `pizzini-repair1:<64 hex secret>:<contact card>`.
/// `client-core/src/messenger.rs` (`parse_repair_code`) is the port.
nonisolated enum RepairCode {
    static let prefix = "pizzini-repair1:"

    static func make(secret: Data, card: String) -> String {
        prefix + secret.map { String(format: "%02x", $0) }.joined() + ":" + card
    }

    /// `(secret, card text)`, or nil for any other text.
    static func parse(_ text: String) -> (secret: Data, card: String)? {
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard t.hasPrefix(prefix) else { return nil }
        let rest = t.dropFirst(prefix.count)
        guard let colon = rest.firstIndex(of: ":") else { return nil }
        let hex = rest[rest.startIndex..<colon]
        guard hex.count == 64, hex.allSatisfy(\.isHexDigit) else { return nil }
        var secret = Data()
        var i = hex.startIndex
        while i < hex.endIndex {
            let j = hex.index(i, offsetBy: 2)
            guard let b = UInt8(hex[i..<j], radix: 16) else { return nil }
            secret.append(b)
            i = j
        }
        return (secret, String(rest[rest.index(after: colon)...]))
    }

    static func showHint() -> String {
        String(
            localized: "Show this code to your contact, in person. They scan it with Pizzini. It works for ten minutes.",
            comment: "Hint above a QR code the user shows to a contact whose secure session could not be proven, so that both phones make a new shared secret in person"
        )
    }
}
