import Foundation
import PizziniCryptoCore

/// Linking a new device (docs/DEVICES-AND-BACKUP.md section 3, "Linking flow").
///
/// Main device: `prepareLinking` builds everything the new device receives,
/// `completeLinking` publishes the new list once the new device confirmed.
/// New device: `establishSessionsAfterLinking` builds a session with every
/// contact device, `establishSiblingSessionsAfterLinking` with our other devices.
extension ChatStore {
    /// Name suggested for a new device.
    func suggestedLinkedDeviceName() -> String {
        guard let id = nextFreeDeviceID() else { return "" }
        return Self.defaultDeviceName(id)
    }

    /// True when another device can be linked: this is the main device, and the
    /// account has room (at most 5 devices) and at least one relay speaks
    /// protocol 4 (a version 3 relay cannot route to a second device).
    var canLinkAnotherDevice: Bool {
        myDeviceID == 1 && nextFreeDeviceID() != nil
    }

    /// A relay that answered a STATUS request on a version 4 connection.
    var hasRelaySupportingLinkedDevices: Bool {
        readyRelays.contains { $0.wireVersion == 4 } || relayWire.values.contains { $0.confirmedV4 }
    }

    /// Build the provisioning for a new device named `name` whose own public key
    /// (made on the new device, shown in its QR code) is `devicePub`. Nothing is
    /// published and nothing changes on this device until `completeLinking`.
    @MainActor
    func prepareLinking(name: String, devicePub: Data, historyDays: Int?) -> LinkProvisioning? {
        guard myDeviceID == 1, let session, let own = myIdentityPublicCached,
              let myKey = try? session.devicePublic(),
              devicePub.count == DeviceList.keyLength,
              let newID = nextFreeDeviceID() else { return nil }
        // The list the new device receives is signed now and published as it is: while a restored primary still waits for
        // its devices, that list would carry devices of the backup nobody has proven (see `publishOwnDeviceList`).
        if Storage.primaryRestoreWaitSince() != nil, !session.ownDeviceKeyListed(), !restoreFallbackPlan(own: own).removing.isEmpty { return nil }
        var entries = ownListEntries(removing: [], deviceKey: myKey)
        guard !entries.contains(where: { $0.devicePub == devicePub }) else { return nil }
        entries.append(.init(id: newID, addedAt: UInt64(Date().timeIntervalSince1970), devicePub: devicePub))
        entries.sort { $0.id < $1.id }
        guard let signed = try? SignedDeviceList.sign(counter: session.nextListCounter(), entries: entries, with: session),
              signed.verify(identity: own) else { return nil }
        do {
            // The new device's own libsignal store: the account identity and its
            // device id; no session of this device is copied, and no list key.
            // Its device key is the one it made itself: it puts it into this
            // store after the import (`adoptImportedSnapshot`).
            let fresh = try Session(identitySeed: try session.identityKeypairBytes())
            try fresh.setLocalDevice(newID)
            for c in state.contacts { try fresh.registerPeer(peerIdentity: c.identityPub) }
            for (identity, l) in devices.lists where identity != own {
                try? fresh.applyDeviceList(owner: identity, signed: l.encode())
            }
            try fresh.registerPeer(peerIdentity: own)
            try fresh.applyDeviceList(owner: own, signed: signed.encode())
            // The pair root and what this device knows of each contact's contribution (PROTOCOL 11.10): the new device's
            // first session with every contact must carry the initiation tag.
            try session.sharePairState(with: fresh)
            let blob = try fresh.serializeExport()
            var rows = devices.ownDevices
            if rows.isEmpty {
                rows = [.init(id: 1, name: Self.defaultPrimaryName, addedAt: Self.ownDeviceAddedAt(entries.first?.addedAt ?? 0), isLocal: true)]
            }
            let rowsForNew = rows.map { LinkProvisioning.OwnDeviceRow(id: $0.id, name: $0.name, addedAt: $0.addedAt) }
                + [LinkProvisioning.OwnDeviceRow(id: newID, name: name, addedAt: Date())]
            return LinkProvisioning(
                deviceStoreBlob: blob, ownIdentity: try session.identityPublic(), newDeviceID: newID,
                newDevicePub: devicePub, newList: signed, ownDevices: rowsForNew, historyDays: historyDays,
            )
        } catch {
            pzLog("[pizzini] could not prepare linking: \(error)")
            return nil
        }
    }

    /// The new device confirmed it holds everything: publish the list that names it.
    @MainActor
    func completeLinking(_ provisioning: LinkProvisioning) -> Bool {
        let name = provisioning.ownDevices.first { $0.id == provisioning.newDeviceID }?.name ?? Self.defaultDeviceName(provisioning.newDeviceID)
        let ok = publishOwnDeviceList(adding: (provisioning.newDeviceID, name, provisioning.newDevicePub), preSigned: provisioning.newList).listWasSent
        if ok {
            diagLog("devices", "linked device \(provisioning.newDeviceID) published")
            // Keep repeating the list and the channel set-up until the new device
            // answers (it erases itself if it hears nothing for 15 minutes).
            watchLinkedDevice(provisioning.newDeviceID)
        }
        return ok
    }

    // MARK: New device, after the import

    /// A session with device 1 of a contact (and the contact's other devices):
    /// ask for their bundles. A request that goes unanswered (their app has not
    /// learned our new list yet) is repeated a few times.
    @MainActor
    func establishSessionsAfterLinking(forContactAt idx: Int) {
        let identity = state.contacts[idx].identityPub
        requestBundleWithHashcash(fromPeer: identity, device: 1)
        for d in devices.devices(of: identity) where d != 1 {
            ensureDeviceChannel(identity: identity, device: d)
        }
        scheduleLinkRetries(forContact: identity)
    }

    @MainActor
    func establishSiblingSessionsAfterLinking() {
        guard let own = myIdentityPublicCached else { return }
        for d in devices.siblings(ownIdentity: own) { ensureDeviceChannel(identity: own, device: d) }
    }

    @MainActor
    private func scheduleLinkRetries(forContact identity: Data) {
        Task { @MainActor [weak self] in
            for _ in 0..<5 {
                try? await Task.sleep(nanoseconds: 90 * 1_000_000_000)
                guard let self, let idx = self.contactIndex(forIdentity: identity) else { return }
                if self.state.contacts[idx].sessionEstablished { break }
                self.requestBundleWithHashcash(fromPeer: identity, device: 1)
            }
        }
    }
}
