import Foundation
import PizziniCryptoCore
import SwiftUI

// MARK: - Result of publishing our own device list

/// How `ChatStore.publishOwnDeviceList` ended. The core adopts the new list before the host stores it, so "stored" and
/// "sent" are separate facts: a storage failure must not stop the list from reaching contacts and siblings.
nonisolated enum DeviceListPublishResult: Equatable {
    /// Adopted, stored and sent.
    case published
    /// Adopted and sent, but the host could not write it to the database. The write is repeated by the maintenance loop.
    case publishedNotSaved
    /// Nothing changed: the core refused the list, or a precondition failed.
    case failed

    /// The new list went out (or is queued), so linking or removal took effect for peers.
    var listWasSent: Bool { self != .failed }
}

// MARK: - Offering the list again after a removal

/// A notice about a removed device reaches a contact or a sibling on a best effort basis: a relay keeps it for 7 days, so a
/// peer that stays offline longer never sees it. After a removal the main device therefore offers the current list again to
/// every peer that shows up, for a bounded time and at a bounded rate. The state is a deadline (persisted) and the time of the
/// last offer per peer (memory only: one more offer after a restart is harmless). The rule matches the Rust client core.
nonisolated enum OwnListRemovalRules {
    /// Long after the 7 days a relay holds a notice, so a holiday or an empty battery does not leave a removed device on a
    /// contact's list.
    static let window: TimeInterval = 30 * 86_400
    /// The least time between two offers to the same peer.
    static let minRepeat: TimeInterval = 6 * 3600

    static func repeatDue(removalUntil: Date?, lastOffer: Date?, now: Date) -> Bool {
        guard let until = removalUntil else { return false }
        guard now < until else { return false }
        guard let last = lastOffer else { return true }
        return now.timeIntervalSince(last) >= minRepeat
    }
}

/// The memory of `ChatStore` for the two rules above and for a list that was adopted but not stored yet. A class so tests can
/// hand the store their own storage and relay behaviour.
@MainActor
final class OwnListOffers {
    /// Persisted in `meta`; loaded on first use once the database is open.
    private var cachedUntil: Date?
    private var untilLoaded = false
    /// Last time our list was sent to a contact (by identity) or to a sibling (by device). This launch only.
    var contacts: [Data: Date] = [:]
    var siblings: [UInt8: Date] = [:]
    /// The list in `devices.lists` was adopted but `saveDeviceList` failed: the maintenance loop writes it again.
    var listUnsaved = false
    /// Test seams: how a list is stored, and how the relay fleet is rebuilt after a removal.
    var saveList: (SignedDeviceList, Data) -> Bool = { Storage.saveDeviceList($0, for: $1) }
    var restartRelays: ((ChatStore) -> Void)?
    /// The wait before the relays are dialled again (`redialRelaysAfterHandled`) and its limit.
    var redialWait: Task<Void, Never>?
    var redialLimit: TimeInterval = 5
    /// True from the request to dial again until it happened or the relays were taken down.
    var redialOwed = false

    var removalUntil: Date? {
        if !untilLoaded, SQLiteStorage.shared != nil {
            cachedUntil = Storage.ownListRemovalUntil()
            untilLoaded = true
        }
        return cachedUntil
    }

    func openRemovalWindow(now: Date = Date()) {
        let until = now.addingTimeInterval(OwnListRemovalRules.window)
        cachedUntil = until
        untilLoaded = true
        Storage.setOwnListRemovalUntil(until)
    }

    func repeatDue(forContact identity: Data, now: Date = Date()) -> Bool {
        OwnListRemovalRules.repeatDue(removalUntil: removalUntil, lastOffer: contacts[identity], now: now)
    }

    func repeatDue(forSibling device: UInt8, now: Date = Date()) -> Bool {
        OwnListRemovalRules.repeatDue(removalUntil: removalUntil, lastOffer: siblings[device], now: now)
    }
}

extension Storage {
    /// End of the window in which the list is offered again after a removal (`meta`, same encoding as the core).
    static func setOwnListRemovalUntil(_ date: Date?) {
        guard let store = SQLiteStorage.shared else { return }
        do { try store.saveMetaDate("own_list_removal_until", date) } catch { pzLog("[pizzini.storage] own list removal window failed: \(error)") }
    }

    static func ownListRemovalUntil() -> Date? {
        guard let store = SQLiteStorage.shared else { return nil }
        return try? store.loadMetaDate("own_list_removal_until")
    }
}

extension ChatStore {
    /// Rebuild the relay fleet so each relay sees the new list in the HELLO and takes route and push token from a removed device.
    @MainActor
    func redialRelaysAfterHandled() {
        dropRelayRedial()
        // What is still on its way through the old connections must be handled first: a notice to a removed device that a
        // relay reads after the new HELLO can never be delivered.
        let answers = relays.filter { $0.state == .connected }.map { $0.beginBarrier(limit: listOffers.redialLimit) }
        guard !answers.isEmpty else { return redialRelays() }
        listOffers.redialOwed = true
        listOffers.redialWait = Task { @MainActor [weak self] in
            for answer in answers {
                for await _ in answer {}
            }
            // Cancelled: the relays were taken down meanwhile, or a newer wait replaced this one.
            guard !Task.isCancelled, let self else { return }
            self.listOffers.redialWait = nil
            // In the background nothing dials by itself; the return to the foreground does.
            guard !self.relayTeardownPending else { return }
            self.redialRelays()
        }
    }

    @MainActor
    func dropRelayRedial() {
        listOffers.redialWait?.cancel()
        listOffers.redialWait = nil
        listOffers.redialOwed = false
    }

    @MainActor
    private func redialRelays() {
        listOffers.redialOwed = false
        if let restart = listOffers.restartRelays { restart(self) } else { connectRelay() }
    }

    /// Device 1: give a sibling that just showed life the current list again, while the removal window is open. Never to a
    /// device that is not in the current list.
    @MainActor
    func offerListToSiblingIfDue(_ device: UInt8, now: Date = Date()) {
        guard myDeviceID == 1, device != 1, let own = myIdentityPublicCached, let session,
              let signed = devices.lists[own], signed.list.deviceIDs.contains(device),
              listOffers.repeatDue(forSibling: device, now: now) else { return }
        listOffers.siblings[device] = now
        var plain = Data([RelayClient.InnerEnvelopeKind.deviceList.rawValue])
        plain.append(signed.encode())
        sendToSibling(device: device, plaintext: plain, messageId: Self.makeMessageId(), ttl: 7 * 86_400)
        if let object = session.signPQAttestation(list: signed.encode()) { sendPQDeviceListToSiblings(object, deviceIDs: [device]) }
    }

    /// Write a list again that the core adopted while the database refused it (storage full, locked).
    @MainActor
    func retryUnsavedOwnDeviceList() {
        guard listOffers.listUnsaved, let own = myIdentityPublicCached, let signed = devices.lists[own] else { return }
        if listOffers.saveList(signed, own) {
            Storage.saveOwnDevices(devices.ownDevices)
            listOffers.listUnsaved = false
            diagLog("devices", "own device list stored after an earlier failure")
        }
    }
}

// MARK: - What the person sees when removing fails

extension View {
    /// Tell the person when removing a device did not end cleanly. `result` is set by the caller after the removal.
    func deviceRemovalNotice(_ result: Binding<DeviceListPublishResult?>) -> some View {
        alert(
            Text(verbatim: result.wrappedValue == .failed
                ? String(localized: "The device is still linked", comment: "Title of the alert shown when removing a linked device failed")
                : String(localized: "Removed, but not saved", comment: "Title of the alert shown when a linked device was removed but the change could not be saved on this device")),
            isPresented: Binding(get: { result.wrappedValue != nil && result.wrappedValue != .published }, set: { if !$0 { result.wrappedValue = nil } }),
        ) {
            Button(String(localized: "OK", comment: "Button that dismisses an alert")) { result.wrappedValue = nil }
        } message: {
            Text(verbatim: result.wrappedValue == .failed
                ? String(localized: "The device could not be removed and is still linked to your account. Try again.", comment: "Message of the alert shown when removing a linked device failed")
                : String(localized: "The device was removed and your contacts were told, but this device could not save the change. It tries again in the background.", comment: "Message of the alert shown when a linked device was removed but the change could not be saved on this device"))
        }
    }
}
