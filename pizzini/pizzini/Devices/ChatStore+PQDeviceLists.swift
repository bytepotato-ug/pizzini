import Foundation
import PizziniCryptoCore

/// Post-quantum device lists, device keys and group signatures, app side (docs/PROTOCOL.md 11.12,
/// `client-core/src/messenger/devices.rs` is the port).
///
/// The core holds every rule. A contact or our own account whose attestation was verified once only has remotely supplied
/// device lists adopted when they arrive with an attestation: the classical list stays the thing the host stores and shows, the attestation is a
/// second object (inner kind 0x18, about 9 KB: the classical list and the hashes of the devices' `Q_dev` keys under `Q_list`) that
/// the core checks and holds until the host's ordinary list handling adopts the list inside. What lives here:
///  - sending the object to contacts that announced support, next to every classical list, and to our own linked devices;
///  - taking an incoming one: `stagePQDeviceList`, then the same path as a classical list (`handleDeviceListEnvelope`);
///  - an object that arrived before its owner's certificate is kept by the core and tried again when the certificate is here;
///  - the primary signs its list again when a linked device registered its `Q_dev` (`ownPQAttestationStale`).
extension ChatStore {
    /// Inner kind 0x18 arrived from a contact device or from one of our own.
    @MainActor
    func handlePQDeviceListEnvelope(payload: Data, from received: Session.SealedReceived) {
        guard let session, let own = myIdentityPublicCached else { return }
        let owner = received.peer
        if owner != own, contactIndex(forIdentity: owner) == nil { return }
        do {
            let listWire = try session.stagePQDeviceList(owner: owner, object: payload)
            // The classical list inside goes through the ordinary handling, which adopts it because the attestation is staged.
            handleDeviceListEnvelope(payload: listWire, from: received)
            persistSession()
        } catch CryptoCoreError.pqListNeedsCertificate {
            diagLog("devices", "pqDeviceList from \(short(owner)) waits for its certificate")
        } catch {
            diagLog("devices", "pqDeviceList from \(short(owner)) refused: \(error)")
        }
    }

    /// An attestation that arrived before the certificate of its owner: try again now that the certificate may be here.
    @MainActor
    func retryPendingPQList(from received: Session.SealedReceived) {
        guard let session, let object = session.takePendingPQList(owner: received.peer) else { return }
        handlePQDeviceListEnvelope(payload: object, from: received)
    }

    /// Send the attestation of our device list to the contact at `idx`, once per list counter, if it announced support. Device 1 only.
    @MainActor
    func offerPQDeviceList(toContactAt idx: Int) {
        guard myDeviceID == 1, let session, idx < state.contacts.count, state.contacts[idx].sessionEstablished,
              let object = session.pqListObjectForDelivery(peer: state.contacts[idx].identityPub) else { return }
        persistSession()
        var inner = Data([RelayClient.InnerEnvelopeKind.pqDeviceList.rawValue])
        inner.append(object)
        if !sendHousekeeping(inner, toContactAt: idx, what: "pqDeviceList") {
            // No chain yet: offered again with the next envelope or chain.
            session.forgetPQListObjectSent(peer: state.contacts[idx].identityPub)
        }
    }

    /// The primary makes `Q_list` the first time it runs this version, and only here (never while loading a store).
    @MainActor
    func ensureOwnPQListKey() {
        guard myDeviceID == 1, let session, session.holdsPQIdentity, !session.holdsPQListKey else { return }
        if session.generatePQListKey() {
            diagLog("devices", "post-quantum list key made on this primary")
            persistSession()
        }
    }

    /// The attestation of the list we just signed, to our own linked devices as well (they pin it like a contact does).
    @MainActor
    func sendPQDeviceListToSiblings(_ object: Data, deviceIDs: [UInt8]) {
        var plain = Data([RelayClient.InnerEnvelopeKind.pqDeviceList.rawValue])
        plain.append(object)
        for d in deviceIDs where d != 1 {
            sendToSibling(device: d, plaintext: plain, messageId: Self.makeMessageId(), ttl: 7 * 86_400)
        }
    }
}
