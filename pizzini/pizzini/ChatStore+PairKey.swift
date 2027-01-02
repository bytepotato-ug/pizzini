import Foundation
import PizziniCryptoCore

/// Pair key, app side (docs/PROTOCOL.md 11.10, `PairKey.swift`).
extension ChatStore {
    /// The contact proved it holds the pair key (0 nothing known, 1 exchanging, 2 enforced).
    @MainActor
    func pairStatus(for identity: Data) -> Int {
        session?.pairStatus(peer: identity) ?? 0
    }

    /// A new session or a bundle of this contact is refused because it cannot prove the pair key: the banner offers the QR
    /// scan, not "accept".
    @MainActor
    func needsPairAgain(for identity: Data, now: Date = Date()) -> Bool {
        // A contact whose post-quantum identity is pinned counts like one that holds the pair key (docs/PROTOCOL.md 11.11).
        PairKeyPolicy.needsPairAgain(
            status: pqStatus(for: identity).required ? 2 : pairStatus(for: identity),
            hasHeldSession: heldSessionReplacements.hasHeld(for: identity),
            lastRefusal: pairBundleRefusals[identity],
            now: now,
        )
    }

    /// `initiateSession` refused a bundle: the contact holds the pair key and the bundle carries no valid tag. Nothing
    /// changed. Remember it for the banner and say so once in a while.
    @MainActor
    func notePairBundleRefusal(from peer: Data, now: Date = Date()) {
        guard let idx = contactIndex(forIdentity: peer) else { return }
        let last = pairBundleRefusals[peer]
        pairBundleRefusals[peer] = now
        diagLog("refresh", "a bundle from \(short(peer)) carries no valid pair tag: refused")
        if PairKeyPolicy.mayShowRefusalNotice(lastNotice: last, now: now) {
            appendSystem(PairKeyPolicy.refusedRowText(), to: idx)
        }
    }

    /// The text of a pairing code to show: our card behind a fresh secret (docs/PROTOCOL.md 11.10, "Re-pairing"), valid ten
    /// minutes. A contact scans it with `pairAgain(withCode:)`.
    @MainActor
    func repairCodeText() -> String? {
        guard let session, let card = myCard, let secret = session.newRepairOffer() else { return nil }
        persistSession()
        return RepairCode.make(secret: secret, card: card.encoded)
    }

    /// The user scanned a pairing code of a contact, in person. What that proves is who stands in front of the user. It does
    /// NOT vouch for a session held before: the held PreKey message may be an attacker's with the same card and safety number.
    /// So nothing held is adopted: the secret in the code makes a new pair key, what is held from that contact is dropped, and a
    /// new session is asked for, which must carry a tag under the new key. False for anything that is no pairing code of a contact.
    @MainActor
    @discardableResult
    func pairAgain(withCode text: String, now: Date = Date()) -> Bool {
        guard let session, let code = RepairCode.parse(text), let card = try? ContactCard.validate(code.card),
              let idx = contactIndex(forIdentity: card.peerId), !isIdentityBlocked(card.peerId),
              session.acceptRepairSecret(peer: card.peerId, secret: code.secret)
        else { return false }
        // The code is a card shown in person: the post-quantum fingerprint it carries is pinned like a scanned card's.
        let numberBefore = safetyNumberWithVersion(for: state.contacts[idx])?.number
        pinPQFingerprint(from: card)
        dropVerificationIfSafetyNumberChanged(forContactAt: idx, numberBefore: numberBefore)
        dropHeldAfterRepair(identity: card.peerId, now: now)
        persistSession()
        appendSystem(PairKeyPolicy.pairedAgainRowText(), to: idx)
        _ = startSessionRefresh(forContactAt: idx, reshipChain: false, now: now, forced: true)
        return true
    }

    /// What was held from a contact (frames, refused bundles) is stale once a pairing in person made a new key.
    @MainActor
    func dropHeldAfterRepair(identity: Data, now: Date = Date()) {
        for d in heldSessionReplacements.devices(now: now).filter({ $0.identity == identity }) {
            _ = heldSessionReplacements.take(identity: identity, device: d.device, now: now)
        }
        keepHeldSessionReplacements()
        pairBundleRefusals[identity] = nil
        repairedAt[identity] = now
    }

    /// After a decrypt: contacts that scanned a code of ours just made a new key; drop what was held from them.
    @MainActor
    func handleRepairAdopted() {
        for identity in session?.takeRepairAdopted() ?? [] { dropHeldAfterRepair(identity: identity) }
    }
}
