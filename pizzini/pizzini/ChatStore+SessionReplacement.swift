import Foundation
import PizziniCryptoCore

/// Session replacement guard, app side (docs/PROTOCOL.md 11.8, "Session replacement").
///
/// `Session.decryptSealed` refuses a PreKey message that would replace a session the contact has acknowledged, unless we
/// served the bundle it uses (a refresh the contact started) or the user accepted it. The refusal changes nothing in the
/// session store. What happens here:
///  1. The frame is held in memory (`HeldSessionReplacements`) and a system row says what happened, at most once per
///     10 minutes per contact device. The old session keeps working in both directions.
///  2. The chat shows a banner with the choice: check the safety number, accept the new session, or ignore it.
///  3. Accept: the core is told (`acceptSessionReplacement`) and the held frames are processed again, oldest first.
///     The first one replaces the session; the acceptance is spent. Ignore: the frames are dropped.
/// A contact who really lost the session (a restored backup, a device transfer) is answered by the normal refresh flow,
/// which opens the window itself; this path is for everything else, and for those the user decides.
extension ChatStore {
    @MainActor
    func holdSessionReplacement(
        _ sealed: Data,
        peer: Data,
        device: UInt8,
        isAckFrame: Bool,
        chainSeed: Bool,
        via client: RelayClient?,
        heldSince: Date?,
    ) {
        // One of our own devices has its channel logic (reset and ask again); a stranger or a blocked contact gets
        // nothing, as for any other frame from such a sender.
        guard peer != myIdentityPublicCached, !isIdentityBlocked(peer), let idx = contactIndex(forIdentity: peer) else {
            diagLog("refresh", "a new session from an unknown, blocked or own identity was dropped")
            return
        }
        refusedReplacementFrames?.insert(sealed)
        let show = heldSessionReplacements.hold(
            identity: peer,
            device: device,
            frame: .init(sealed: sealed, isAckFrame: isAckFrame, chainSeed: chainSeed, heldSince: heldSince ?? Date(), client: client),
            now: Date(),
        )
        keepHeldSessionReplacements()
        diagLog("refresh", "a PreKey message from \(short(peer)) would replace an acknowledged session: held, the old session stays")
        // A late message of a contact we just paired with in person (sent before the scan): stale, no banner, no row.
        if let at = repairedAt[peer], Date().timeIntervalSince(at) < 600 {
            _ = heldSessionReplacements.take(identity: peer, device: device, now: Date())
            keepHeldSessionReplacements()
            return
        }
        if show {
            appendSystem(SessionReplacementPolicy.heldRowText(), to: idx)
        }
    }

    /// Rebuild the held frames from the snapshot the session was loaded from (a restart).
    @MainActor
    func loadHeldSessionReplacements() {
        guard let session, let blob = try? session.heldReplacements() else {
            heldSessionReplacements = HeldSessionReplacements()
            return
        }
        heldSessionReplacements = HeldSessionReplacements(decoding: blob)
    }

    /// Put the held frames into the session snapshot and save it: a relayed frame is never sent again, so a held frame
    /// lost with the process would be lost for good.
    @MainActor
    func keepHeldSessionReplacements() {
        try? session?.setHeldReplacements(heldSessionReplacements.encode())
        persistSession()
    }

    /// Whether a new session of this contact (any device) is waiting for the user's decision.
    @MainActor
    func hasHeldSessionReplacement(for identity: Data) -> Bool {
        heldSessionReplacements.hasHeld(for: identity)
    }

    /// The user accepted the new session: the core commits the next replacement of each held device and the held frames
    /// are processed again.
    @MainActor
    func acceptHeldSessionReplacement(forContactAt idx: Int, now: Date = Date()) {
        guard idx >= 0, idx < state.contacts.count, let session else { return }
        let peer = state.contacts[idx].identityPub
        let devices = heldSessionReplacements.devices(now: now).filter { $0.identity == peer }
        guard !devices.isEmpty else { return }
        appendSystem(SessionReplacementPolicy.acceptedRowText(), to: idx)
        for d in devices {
            let frames = heldSessionReplacements.frames(identity: peer, device: d.device, now: now)
            do {
                try session.acceptSessionReplacement(peer: peer, device: d.device)
            } catch {
                diagLog("refresh", "accepting a held session failed: \(error)")
                continue
            }
            // The grant is saved before anything is replayed, and the frames
            // stay held until their result is saved: a replay that happens
            // twice is rejected as a duplicate, a lost frame stays lost.
            keepHeldSessionReplacements()
            var processed: Set<Data> = []
            for f in frames {
                guard let client = f.client ?? readyRelays.first else { continue }
                refusedReplacementFrames = []
                defer { refusedReplacementFrames = nil }
                if f.chainSeed {
                    handleChainSeedFrame(f.sealed, via: client, heldSince: f.heldSince)
                } else {
                    handleSealedFrame(f.sealed, isAckFrame: f.isAckFrame, via: client, heldSince: f.heldSince)
                }
                if refusedReplacementFrames?.contains(f.sealed) == false { processed.insert(f.sealed) }
            }
            guard persistSession() else { continue }
            heldSessionReplacements.remove(identity: peer, device: d.device, sealed: processed)
            keepHeldSessionReplacements()
        }
    }

    /// The user does not want the new session: the held frames are dropped and the old session stays.
    @MainActor
    func ignoreHeldSessionReplacement(forContactAt idx: Int, now: Date = Date()) {
        guard idx >= 0, idx < state.contacts.count else { return }
        let peer = state.contacts[idx].identityPub
        // A refused bundle (PROTOCOL 11.10) leaves no frame, only the banner: ignoring ends it.
        pairBundleRefusals[peer] = nil
        let devices = heldSessionReplacements.devices(now: now).filter { $0.identity == peer }
        guard !devices.isEmpty else { return }
        for d in devices {
            _ = heldSessionReplacements.take(identity: peer, device: d.device, now: now)
        }
        keepHeldSessionReplacements()
        appendSystem(SessionReplacementPolicy.ignoredRowText(), to: idx)
    }
}
