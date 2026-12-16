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

/// A primary restored from a backup holds an OLD copy of its own device list: devices linked after
/// the backup are missing from it, and a list published from it would make them erase themselves.
/// So it does not publish at once when its backup knew linked devices: it waits for a newer own
/// list from those devices (they attach it to what they send), up to this long.
nonisolated enum RestorePublishRules {
    static let grace: TimeInterval = 5 * 60

    /// Whether the restored primary publishes its list now.
    /// - `waitingSince`: when the restore happened (nil: not a restore, publish at once).
    /// - `backupKnewLinkedDevices`: the restored store has ever assigned a device id above 1.
    static func publishNow(waitingSince: Date?, backupKnewLinkedDevices: Bool, now: Date) -> Bool {
        guard let since = waitingSince, backupKnewLinkedDevices else { return true }
        return now.timeIntervalSince(since) >= grace
    }
}

/// What an imported snapshot changes about the own group sender-key chains and the device list work that follows
/// (`ChatStore.adoptImportedSnapshot`, PROTOCOL 21.4). A pure function of the kind, so the Rust client core replays it.
///
/// The own chain of every group is forgotten (and a new one made) for a restored backup, whose chain is older than the
/// members' copies of it, and for a provisioning snapshot, whose chain is the main device's. A device TRANSFER keeps it:
/// the old phone goes offline before the snapshot is read (21.3 rule 1), comes back online only if the transfer failed
/// before END, and erases itself after CONFIRMED, so the chain in the snapshot is the last one anybody used and only the
/// new phone continues it. Two devices of one account never share a chain.
nonisolated enum PostImportRules {
    struct Plan: Equatable {
        /// The restored primary waits for the newest own list before it publishes.
        var waitForOwnList: Bool
        /// The half linked timer starts.
        var linkPending: Bool
        /// Every group forgets its own chain id.
        var invalidateGroupChains: Bool
        /// The primary asks for its own list at once.
        var ensureOwnList: Bool
    }

    static func plan(for kind: SnapshotKind) -> Plan {
        Plan(
            waitForOwnList: kind == .backup,
            linkPending: kind == .linkedDevice,
            invalidateGroupChains: kind != .transfer,
            ensureOwnList: kind != .linkedDevice,
        )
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
        /// Identity the envelope claims to come from (cheap to read, not trusted): the unit of the per-sender cap.
        var sender: Data? = nil
    }

    static let capacity = 20
    /// One sender (the claimed one: the envelope is not opened) can take at most this many places, so a
    /// device that floods cannot push everybody else's held frames out.
    static let perSenderCapacity = 4
    static let lifetime: TimeInterval = 60 * 60

    private(set) var frames: [Frame] = []

    /// Hold a frame (one copy of each; when full the oldest of the sender with the most frames goes).
    mutating func hold(_ frame: Frame, now: Date) {
        frames.removeAll { now.timeIntervalSince($0.heldSince) >= Self.lifetime }
        if frames.contains(where: { $0.sealed == frame.sealed }) { return }
        if let sender = frame.sender {
            let mine = frames.indices.filter { frames[$0].sender == sender }
            if mine.count >= Self.perSenderCapacity, let oldest = mine.first { frames.remove(at: oldest) }
        }
        if frames.count >= Self.capacity {
            var counts: [Data: Int] = [:]
            for f in frames { if let s = f.sender { counts[s, default: 0] += 1 } }
            // A tie goes to the sender with the lowest key: the plain `max(by:)` over a Dictionary broke ties by
            // the dictionary's iteration order, which changes with every launch, so which frame went was random
            // (found by the Rust core's golden vectors, 2026-12-03; client-core/src/devices/rules.rs breaks the
            // tie the same way).
            if let heaviest = counts.max(by: { $0.value != $1.value ? $0.value < $1.value : $1.key.lexicographicallyPrecedes($0.key) })?.key,
               let i = frames.firstIndex(where: { $0.sender == heaviest }) {
                frames.remove(at: i)
            } else {
                frames.removeFirst()
            }
        }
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
            // Device 1 is never erased by a list: it is the device that signs them. A restored primary
            // (new device key) that learns a newer list than its backup adopts it and publishes its own key
            // into it. Any other device that is no longer named was removed.
            if myDeviceID == 1 {
                diagLog("devices", "newer own device list does not name this primary's key; adopting and republishing")
                applyAcceptedDeviceList(signed, owner: owner)
                ensureOwnDeviceList()
                return
            }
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
    func holdGatedFrame(_ sealed: Data, isAckFrame: Bool, chainSeed: Bool, via client: RelayClient?, heldSince: Date?, sender: Data? = nil) {
        syncAllDeviceListsFromCore()
        gatedFrames.hold(
            .init(sealed: sealed, isAckFrame: isAckFrame, chainSeed: chainSeed, heldSince: heldSince ?? Date(), client: client, sender: sender),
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
        // The post-quantum identity (docs/PROTOCOL.md 11.11) is made here too, and only here; so is its list key (11.12).
        ensureOwnPQIdentity()
        ensureOwnPQListKey()
        // A primary without a list key: either an app updated from a version before device keys (no
        // contact has pinned anything yet) or a restore of such a backup that the user confirmed.
        // Loading a store never makes a key by itself; this is the one place that does.
        if session.listPublic() == nil, session.generateListKey() {
            diagLog("devices", "list key made on this primary")
            persistSession()
            if Storage.primaryRestoreWaitSince() != nil {
                // The user chose to restore a backup that predates device keys: say once, in every chat,
                // what that means for the contacts that had saved the old key.
                let text = String(localized: "Your device list key was renewed after restoring an older backup. Contacts who saved your old key ignore your device lists until you add each other again with a new QR code. Messages still arrive.", comment: "System line shown once inside every chat after a backup made before device keys was restored")
                for i in state.contacts.indices { appendSystem(text, to: i) }
            }
        }
        if devices.lists[own] != nil, session.ownDeviceKeyListed() {
            endRestoreWait()
            // A linked device registered its post-quantum key, or the attestation was never made: sign the list again and attest it.
            if session.ownPQAttestationStale, publishOwnDeviceList().listWasSent {
                diagLog("devices", "own device list published again with its post-quantum attestation")
            }
            return
        }
        guard session.listPublic() != nil else {
            diagLog("devices", "no list key on this primary; cannot publish a device list")
            return
        }
        // Restored from a backup that knew linked devices: wait for the newest own list from them
        // instead of overwriting it with the backup's old copy (see `RestorePublishRules`).
        let knewLinked = (2...UInt8(DeviceList.maxDevices)).contains { session.deviceIDEverAssigned($0) }
        let waitSince = Storage.primaryRestoreWaitSince()
        guard RestorePublishRules.publishNow(waitingSince: waitSince, backupKnewLinkedDevices: knewLinked, now: Date()) else {
            diagLog("devices", "restored primary waits for the newest own device list from its devices")
            return
        }
        // No newer list came. The backup's copy may still name a device that was removed after the backup was made, so a
        // restored primary republishes only the devices that proved themselves during the wait; the others are removed
        // (and told so) and have to be linked again. `publishOwnDeviceList` applies that while the wait is set and ends it;
        // a first publication or a transfer is not filtered.
        if publishOwnDeviceList().listWasSent {
            diagLog("devices", "own device list published")
        }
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
        // A restore that is still waiting: the devices of the backup that have not proven themselves are watched again.
        watchRestoreCandidates()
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
                self.ensureOwnDeviceList()
                self.retryUnsavedOwnDeviceList()
                self.flushAllDeviceBacklogs()
                self.settleGroupRequests()
                _ = self.gatedFrames.takeAll(now: Date()).map { self.gatedFrames.hold($0, now: Date()) }
                try? await Task.sleep(nanoseconds: 30 * 1_000_000_000)
            }
        }
    }
}
