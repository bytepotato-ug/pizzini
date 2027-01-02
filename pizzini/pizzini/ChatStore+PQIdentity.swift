import Foundation
import PizziniCryptoCore

/// Post-quantum identity, app side (docs/PROTOCOL.md 11.11, `client-core/src/messenger.rs` is the port).
///
/// The crypto core does the work: every account has a `Q_id` (ML-DSA-65) next to its identity key, its fingerprint `F` rides in the
/// contact card (`?q=`), and a contact whose `F` was pinned (or that showed a valid certificate once) must prove it on every bundle
/// it serves and on the first message of every session. A bundle or a session without the proof is refused, whatever else it
/// carries. What is left to the host, and lives here:
///  - making the account's `Q_id` once (the primary, together with its device list), never silently while loading a store;
///  - pinning the fingerprint of a scanned card BEFORE the bundle request goes out;
///  - sending our certificate once, inside the session, to a contact that announced it understands it (inner kind 0x17), and
///    pinning the certificate of a contact on first use;
///  - for a contact in this state the banner must not offer "accept" (a thief of the identity key passes a safety number check):
///    like the pair key (`PairKey.swift`) the way back is the card, shown and scanned in person.
extension ChatStore {
    /// 0 nothing known, 1 announced, 2 fingerprint pinned and certificate not seen, 3 certificate verified.
    @MainActor
    func pqStatus(for identity: Data) -> Session.PQStatus {
        session?.pqStatus(peer: identity) ?? Session.PQStatus(level: 0, required: false, fromCard: false)
    }

    /// The primary makes the account's post-quantum identity the first time it runs this version. A store loaded from an older
    /// blob never gets one by itself (a restored backup that silently made a new key would lock the account out of every
    /// contact that pinned the old one): `ensureOwnDeviceList` is the one caller.
    @MainActor
    func ensureOwnPQIdentity() {
        guard myDeviceID == 1, let session, !session.holdsPQIdentity else { return }
        if session.generatePQIdentity() {
            diagLog("devices", "post-quantum identity made on this primary")
            persistSession()
        }
    }

    /// The fingerprint of a scanned card goes into the store before anything else is asked of the contact.
    @MainActor
    func pinPQFingerprint(from card: ContactCard) {
        guard let session, let fp = card.pqFingerprint else { return }
        if session.pinPQFingerprint(identity: card.peerId, fingerprint: fp) {
            diagLog("pq", "pinned the post-quantum fingerprint of \(short(card.peerId)) from its card")
        }
    }

    /// A bundle (or a certificate inside the session) of a contact did not match the post-quantum identity we pinned: nothing
    /// changed. Remember it for the banner and say so once in a while.
    @MainActor
    func notePQRefusal(from peer: Data, now: Date = Date()) {
        guard let idx = contactIndex(forIdentity: peer) else { return }
        let last = pairBundleRefusals[peer]
        pairBundleRefusals[peer] = now
        diagLog("pq", "a bundle or certificate from \(short(peer)) does not match its post-quantum identity: refused")
        if PairKeyPolicy.mayShowRefusalNotice(lastNotice: last, now: now) {
            appendSystem(PQIdentityPolicy.refusedRowText(), to: idx)
        }
    }

    /// Inner kind 0x17 arrived from a contact device: pin it on first use, or check it against the card.
    @MainActor
    func handlePQIdentityEnvelope(payload: Data, from received: Session.SealedReceived) {
        guard let session else { return }
        guard payload.count == PQIdentityPolicy.certificateLength else {
            diagLog("pq", "pqIdentity of the wrong length from \(short(received.peer)) ignored")
            return
        }
        if session.acceptPQCertificate(peer: received.peer, certificate: payload) {
            persistSession()
            // An attestation of this contact that came first can be checked now.
            retryPendingPQList(from: received)
            return
        }
        notePQRefusal(from: received.peer)
    }

    /// The contact announced it understands post-quantum identities: send it our certificate once. Device 1 only, like the list.
    @MainActor
    func offerPQIdentity(toContactAt idx: Int) {
        guard myDeviceID == 1, let session, state.contacts[idx].sessionEstablished,
              let cert = session.pqCertificateForDelivery(peer: state.contacts[idx].identityPub) else { return }
        persistSession()
        var inner = Data([RelayClient.InnerEnvelopeKind.pqIdentity.rawValue])
        inner.append(cert)
        sendHousekeeping(inner, toContactAt: idx, what: "pqIdentity")
    }

    /// A housekeeping message to device 1 of a contact: sealed, kept in the outbox, sent to every relay. Without a chain it is not
    /// sent (the certificate is offered again by the next envelope of that contact).
    @MainActor
    @discardableResult
    func sendHousekeeping(_ inner: Data, toContactAt idx: Int, what: String) -> Bool {
        guard let session else { return false }
        let messageId = Self.makeMessageId()
        let contact = state.contacts[idx]
        guard let token = mintV2DeliveryToken(forContactAt: idx) else {
            diagLog("pq", "\(what) for \(short(contact.identityPub)) deferred (no chain)")
            return false
        }
        do {
            let sealed = try session.encryptSealed(peer: contact.identityPub, messageId: messageId, plaintext: inner)
            guard persistSession() else {
                rollbackV2DeliveryToken(forContactAt: idx, mintedIndex: token.index)
                return false
            }
            let wire = HashChainToken.encode(token)
            var entry = OutboxEntry(
                messageId: messageId, recipientPeerId: contact.identityPub, sealedCiphertext: sealed, token: wire,
                ttl: TimeInterval(7 * 86_400), sentAt: Date(), retries: 0, deliveredAt: nil, failedAt: nil, relayedAt: nil,
                companions: nil,
            )
            outbox.entries[messageId] = entry
            Storage.upsertOutboxEntry(entry)
            let n = sendSealedToRelays(toPeer: contact.identityPub, sealedCiphertext: sealed, ttlSeconds: 7 * 86_400, baseToken: wire)
            if n > 0 {
                entry.relayedAt = Date()
                entry.token = Data()
                outbox.entries[messageId] = entry
                Storage.upsertOutboxEntry(entry)
            }
            return true
        } catch {
            rollbackV2DeliveryToken(forContactAt: idx, mintedIndex: token.index)
            return false
        }
    }

    /// The safety number to show for a contact: version 2 (it commits to both post-quantum fingerprints) once both are known,
    /// version 1 until then. `isV2` says which, so the screen can tell the user why the number changed.
    @MainActor
    func safetyNumberWithVersion(for contact: Contact) -> (number: String, isV2: Bool)? {
        guard let myId = myIdentityPublicCached else { return nil }
        if let fps = session?.safetyNumberFingerprints(peer: contact.identityPub) {
            return (SafetyNumber.deriveV2(localIdentity: myId, localFingerprint: fps.own, peerIdentity: contact.identityPub, peerFingerprint: fps.theirs), true)
        }
        return (SafetyNumber.derive(localIdentity: myId, peerIdentity: contact.identityPub), false)
    }

    /// The pinned post-quantum fingerprint of a contact as four groups of eight hex digits (the first 16 bytes), for the safety
    /// number screen. nil while none is pinned.
    @MainActor
    func pqFingerprintText(of contact: Contact) -> String? {
        guard let fp = session?.pqFingerprint(of: contact.identityPub) else { return nil }
        let hex = fp.prefix(16).map { String(format: "%02X", $0) }.joined()
        let groups = stride(from: 0, to: hex.count, by: 8).map { i -> String in
            let a = hex.index(hex.startIndex, offsetBy: i)
            return String(hex[a..<hex.index(a, offsetBy: 8)])
        }
        return groups.joined(separator: " ")
    }

    /// The first time a contact's safety number becomes version 2 (both fingerprints known) the chat gets one line that says why
    /// the number is different now. The core remembers it per contact (it travels in a backup).
    @MainActor
    func noteSafetyNumberUpgrade(forContactAt idx: Int) {
        guard idx < state.contacts.count, let session, session.takeSafetyNumberUpgrade(peer: state.contacts[idx].identityPub) else { return }
        persistSession()
        // The mark says the user compared a number; the number they compared (version 1) is not the one shown now.
        let wasVerified = state.contacts[idx].verifiedAt != nil
        if wasVerified {
            state.contacts[idx].verifiedAt = nil
            Storage.upsertContact(state.contacts[idx])
            syncContactChanged(at: idx)
        }
        appendSystem(PQIdentityPolicy.safetyNumberUpgradedRowText(verified: wasVerified), to: idx)
    }

    /// A scan in person replaced a pin of a known contact: when the safety number is a different one now, the user's earlier
    /// comparison is void, so the mark goes and the chat says why.
    @MainActor
    func dropVerificationIfSafetyNumberChanged(forContactAt idx: Int, numberBefore: String?) {
        guard idx < state.contacts.count, state.contacts[idx].verifiedAt != nil,
              let numberBefore, let numberAfter = safetyNumberWithVersion(for: state.contacts[idx])?.number,
              numberBefore != numberAfter else { return }
        state.contacts[idx].verifiedAt = nil
        Storage.upsertContact(state.contacts[idx])
        syncContactChanged(at: idx)
        appendSystem(PQIdentityPolicy.safetyNumberChangedByScanRowText(), to: idx)
    }
}

nonisolated enum PQIdentityPolicy {
    /// `pq::CERT_LEN` of the core.
    static let certificateLength = 5371

    static func refusedRowText() -> String {
        String(
            localized: "This contact could not prove its post-quantum identity. Its new secure session is refused and your current one stays in place. If they reinstalled the app, scan their code again in person.",
            comment: "System line shown in a one-to-one chat when the contact's app answered a request for a new secure session without the proof of its post-quantum identity (the key that its QR code named when the user scanned it, for example after a reinstall), and the app refused it. The user is told the old session stays and to scan the contact's QR code again in person"
        )
    }

    static func safetyNumberChangedByScanRowText() -> String {
        String(
            localized: "The safety number with this contact changed because you scanned their code again. It is no longer marked as verified. Compare it with them again to verify.",
            comment: "System line shown in a one-to-one chat when scanning the contact's QR code in person again replaced the keys pinned for them, so the safety number is a different one and the verified mark was removed. The user is asked to compare the new number again"
        )
    }

    static func safetyNumberUpgradedRowText(verified: Bool) -> String {
        if verified {
            return String(
                localized: "The safety number with this contact changed because it now includes your post-quantum identities. Compare it with them again to verify.",
                comment: "System line shown once in a one-to-one chat when the safety number changes because the post-quantum identities of both people are now part of it. The contact had been verified with the old number, so the user is asked to compare the new number again"
            )
        }
        return String(
            localized: "The safety number with this contact changed because it now includes your post-quantum identities.",
            comment: "System line shown once in a one-to-one chat when the safety number changes because the post-quantum identities of both people are now part of it"
        )
    }
}
