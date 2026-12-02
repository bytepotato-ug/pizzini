import Foundation
import PizziniCryptoCore

// MARK: - Pure rules (testable without a store)

/// What happens to a device that was linked but has not heard from device 1
/// (docs/DEVICES-AND-BACKUP.md section 3, "Half-linked devices").
nonisolated enum LinkPendingRules {
    /// A newly provisioned device that has not received a single envelope from
    /// device 1 (proven by device 1's listed key) within this long erases itself.
    static let deadline: TimeInterval = 15 * 60
    /// The main device keeps retrying after a link for this long, then removes a
    /// device that never answered (it has erased itself by then).
    static let primaryPatience: TimeInterval = 20 * 60
    /// How often the main device repeats the list and the channel set-up.
    static let primaryRetryInterval: TimeInterval = 60

    static func shouldWipe(pendingSince: Date?, now: Date) -> Bool {
        guard let since = pendingSince else { return false }
        return now.timeIntervalSince(since) >= deadline
    }

    enum PrimaryAction: Equatable { case wait, retry, removeUnanswered }

    static func primaryAction(publishedAt: Date, lastHeard: Date?, lastRetry: Date?, now: Date) -> PrimaryAction {
        if let heard = lastHeard, heard >= publishedAt { return .wait }
        if now.timeIntervalSince(publishedAt) >= primaryPatience { return .removeUnanswered }
        if let last = lastRetry, now.timeIntervalSince(last) < primaryRetryInterval { return .wait }
        return .retry
    }
}

/// How long we keep asking a device of a contact to open a channel.
nonisolated enum DeviceChannelPolicy {
    static let giveUpAfter: TimeInterval = 7 * 86_400
    static func shouldGiveUp(wantedSince: Date, now: Date) -> Bool {
        now.timeIntervalSince(wantedSince) >= giveUpAfter
    }
}

/// Envelopes the device gate refused because the list that makes them
/// acceptable has not arrived yet (a relay deletes an envelope once it is
/// delivered, and a new device or a restored primary can speak before its list
/// reaches the contact). Held for a short while, in memory only, and tried
/// again whenever a device list is adopted.
nonisolated struct GatedFrameBuffer {
    struct Frame {
        let sealed: Data
        let isAckFrame: Bool
        let chainSeed: Bool
        let heldSince: Date
        let client: RelayClient?
    }

    static let capacity = 20
    static let lifetime: TimeInterval = 10 * 60

    private(set) var frames: [Frame] = []

    /// Hold a frame (one copy of each; the oldest goes when full).
    mutating func hold(_ frame: Frame, now: Date) {
        frames.removeAll { now.timeIntervalSince($0.heldSince) >= Self.lifetime }
        if frames.contains(where: { $0.sealed == frame.sealed }) { return }
        if frames.count >= Self.capacity { frames.removeFirst() }
        frames.append(frame)
    }

    /// Everything still worth trying; the buffer is emptied.
    mutating func takeAll(now: Date) -> [Frame] {
        let fresh = frames.filter { now.timeIntervalSince($0.heldSince) < Self.lifetime }
        frames.removeAll()
        return fresh
    }
}

// MARK: - Store side

extension ChatStore {
    // MARK: Lists the core adopted on its own

    /// An envelope can carry the sender's newest list; the core adopts it
    /// before checking the proof. Persist and apply what the core holds when it
    /// is newer than what the host holds.
    @MainActor
    func syncDeviceListFromCore(owner: Data) {
        guard let session, let own = myIdentityPublicCached,
              let coreCounter = session.peerListCounter(identity: owner) else { return }
        if let held = devices.lists[owner]?.list.counter, held >= coreCounter { return }
        guard let wire = session.peerListWire(identity: owner),
              let signed = SignedDeviceList.decode(wire), signed.list.counter == coreCounter,
              signed.verify(identity: owner) else { return }
        if owner == own, let myKey = try? session.devicePublic(), signed.list.devicePub(of: myDeviceID) != myKey {
            diagLog("devices", "own device list no longer names this device; removing this device")
            wipeAfterRemovalFromAccount()
            return
        }
        if owner != own, contactIndex(forIdentity: owner) == nil { return }
        applyAcceptedDeviceList(signed, owner: owner)
    }

    @MainActor
    func syncAllDeviceListsFromCore() {
        guard let own = myIdentityPublicCached else { return }
        syncDeviceListFromCore(owner: own)
        for c in state.contacts { syncDeviceListFromCore(owner: c.identityPub) }
    }

    // MARK: Gate refusals

    /// The gate refused an envelope from a known contact (not in the list, or no
    /// valid proof by the listed key). The core may just have adopted a list the
    /// envelope carried; either way hold the bytes for the list that may still
    /// be on its way.
    @MainActor
    func holdGatedFrame(_ sealed: Data, isAckFrame: Bool, chainSeed: Bool, via client: RelayClient?, heldSince: Date?) {
        syncAllDeviceListsFromCore()
        gatedFrames.hold(
            .init(sealed: sealed, isAckFrame: isAckFrame, chainSeed: chainSeed, heldSince: heldSince ?? Date(), client: client),
            now: Date(),
        )
        diagLog("devices", "envelope held for a device list (\(gatedFrames.frames.count) held)")
    }

    @MainActor
    func retryGatedFrames() {
        let frames = gatedFrames.takeAll(now: Date())
        guard !frames.isEmpty else { return }
        for f in frames {
            guard let client = f.client ?? readyRelays.first else { continue }
            if f.chainSeed {
                handleChainSeedFrame(f.sealed, via: client, heldSince: f.heldSince)
            } else {
                handleSealedFrame(f.sealed, isAckFrame: f.isAckFrame, via: client, heldSince: f.heldSince)
            }
        }
    }

    // MARK: Our own list

    /// Device 1: make sure the account has a list, and that it names this
    /// device with its CURRENT key. The first list is published before any
    /// device is linked, so contacts pin the list key early; after a restore or
    /// a transfer this device has a new key and republishes at once (counter
    /// from the clock, so the stale copy in the backup does not matter).
    @MainActor
    func ensureOwnDeviceList() {
        guard myDeviceID == 1, let session, let own = myIdentityPublicCached else { return }
        if devices.lists[own] != nil, session.ownDeviceKeyListed() { return }
        guard session.listPublic() != nil else {
            diagLog("devices", "no list key on this primary; cannot publish a device list")
            return
        }
        if publishOwnDeviceList() { diagLog("devices", "own device list published") }
    }

    // MARK: Half-linked devices

    /// A device was just linked from a provisioning: it must hear from device 1
    /// within `LinkPendingRules.deadline` or it erases itself.
    @MainActor
    func beginLinkPending() {
        Storage.setLinkPending(Date())
    }

    @MainActor
    func confirmLinkedIfPending() {
        guard Storage.linkPendingSince() != nil,
              let session, session.ownDeviceKeyListed() else { return }
        Storage.setLinkPending(nil)
        diagLog("devices", "link confirmed by device 1")
    }

    @MainActor
    func checkLinkPending() {
        guard myDeviceID != 1, LinkPendingRules.shouldWipe(pendingSince: Storage.linkPendingSince(), now: Date()) else { return }
        diagLog("devices", "linked device never heard from device 1; erasing this device")
        Storage.setLinkPending(nil)
        wipeAfterRemovalFromAccount()
    }

    /// Main device: watch a device that was just linked until it answers.
    @MainActor
    func watchLinkedDevice(_ id: UInt8, publishedAt: Date = Date()) {
        linkWatch[id] = publishedAt
    }

    @MainActor
    func checkLinkWatch() {
        guard myDeviceID == 1, let own = myIdentityPublicCached, !linkWatch.isEmpty else { return }
        let now = Date()
        for (id, publishedAt) in linkWatch {
            switch LinkPendingRules.primaryAction(publishedAt: publishedAt, lastHeard: siblingLastHeard[id], lastRetry: linkWatchRetried[id], now: now) {
            case .wait:
                if let heard = siblingLastHeard[id], heard >= publishedAt { linkWatch[id] = nil; linkWatchRetried[id] = nil }
            case .retry:
                linkWatchRetried[id] = now
                if let signed = devices.lists[own] {
                    var plain = Data([RelayClient.InnerEnvelopeKind.deviceList.rawValue])
                    plain.append(signed.encode())
                    sendToSibling(device: id, plaintext: plain, messageId: Self.makeMessageId(), ttl: 3_600)
                }
                ensureDeviceChannel(identity: own, device: id)
            case .removeUnanswered:
                diagLog("devices", "linked device \(id) never answered; removing it")
                linkWatch[id] = nil
                linkWatchRetried[id] = nil
                removeLinkedDevice(id)
            }
        }
    }

    /// After a launch: a device linked in the last minutes that has not answered is watched again.
    @MainActor
    func rebuildLinkWatch() {
        guard myDeviceID == 1, let own = myIdentityPublicCached else { return }
        for row in devices.ownDevices where row.id != 1 && siblingLastHeard[row.id] == nil
            && Date().timeIntervalSince(row.addedAt) < LinkPendingRules.primaryPatience {
            linkWatch[row.id] = row.addedAt
        }
        _ = own
    }

    // MARK: Maintenance

    /// One loop, started once per launch (and after an import): everything above
    /// that is driven by time.
    @MainActor
    func startDeviceMaintenance() {
        guard deviceMaintenanceTask == nil else { return }
        rebuildLinkWatch()
        deviceMaintenanceTask = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                self.checkLinkPending()
                self.checkLinkWatch()
                _ = self.gatedFrames.takeAll(now: Date()).map { self.gatedFrames.hold($0, now: Date()) }
                try? await Task.sleep(nanoseconds: 30 * 1_000_000_000)
            }
        }
    }
}
