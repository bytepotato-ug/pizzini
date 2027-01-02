import Foundation
import PizziniCryptoCore

/// Linked devices in the chat engine (docs/DEVICES-AND-BACKUP.md section 3,
/// docs/PROTOCOL.md 11.9). Everything that differs from a single-device
/// account lives here; a store without linked devices takes none of these
/// paths (every `devices(of:)` answer is `[1]`).
///
/// Vocabulary: a *channel* is the state toward one remote (identity, device):
/// the libsignal session (inside `Session`), the delivery-token chain we send
/// with, and the serve timestamps. Device 1 of a contact keeps that state in
/// `Contact` (unchanged); every other (identity, device) uses
/// `DeviceDirectory.Channel`. Our own other devices are channels of OUR OWN
/// identity.
extension ChatStore {
    // MARK: - Directory and receive gate

    /// Reload the directory from the database and push the device lists into
    /// the libsignal store, whose receive gate refuses unlisted devices.
    func reloadDeviceDirectory() {
        devices = Storage.loadDeviceDirectory()
        applyDeviceGates()
    }

    /// Make the libsignal store agree with the device lists: the local device
    /// id, and every list the database holds that the store does not (a store
    /// rebuilt from a backup export keeps its lists, but an older store may
    /// not). The store verifies each list again (both signatures, pinned list
    /// key, counter) before it follows it; an identity without a list keeps
    /// the default (device 1 only).
    func applyDeviceGates() {
        guard let session, let own = myIdentityPublicCached else { return }
        if (try? session.localDevice()) != devices.localDevice {
            do { try session.setLocalDevice(devices.localDevice) }
            catch { pzLog("[pizzini] could not set the local device id: \(error)") }
        }
        for (identity, signed) in devices.lists {
            let held = session.peerListCounter(identity: identity)
            if held == nil || held! < signed.list.counter {
                if identity != own { try? session.registerPeer(peerIdentity: identity) }
                do { try session.applyDeviceList(owner: identity, signed: signed.encode()) }
                catch { diagLog("devices", "stored device list of \(short(identity)) not adopted: \(error)") }
            }
        }
        // A linked device that has not received a list yet still accepts its
        // siblings by id (the receive gate also checks their proof once a list is known).
        if devices.lists[own] == nil, devices.localDevice != 1 {
            try? session.setPeerDevices(identity: own, devices: devices.siblings(ownIdentity: own))
        }
    }

    var myDeviceID: UInt8 { devices.localDevice }

    /// Relay protocol 4 is spoken when a device other than 1 exists anywhere
    /// we talk, or this install is not device 1 (see `RelayWireDecision`).
    var needsRelayProtocolV4: Bool {
        guard let own = myIdentityPublicCached else { return false }
        // A primary that ever linked a device keeps speaking version 4 even after removing them all:
        // the relay has pinned its device key and refuses HELLO version 3 for the account, and a
        // removed device (which still holds the identity key) must not be able to use version 3.
        if myDeviceID == 1, let session, (2...UInt8(DeviceList.maxDevices)).contains(where: { session.deviceIDEverAssigned($0) }) { return true }
        return devices.needsProtocolV4(ownIdentity: own)
    }

    // MARK: - Channels and delivery tokens

    func deviceChannel(_ identity: Data, _ device: UInt8) -> DeviceDirectory.Channel {
        devices.channels[.init(identity: identity, device: device)] ?? DeviceDirectory.Channel()
    }

    func mutateDeviceChannel(_ identity: Data, _ device: UInt8, _ body: (inout DeviceDirectory.Channel) -> Void) {
        let key = DeviceDirectory.Key(identity: identity, device: device)
        var ch = devices.channels[key] ?? DeviceDirectory.Channel()
        body(&ch)
        devices.channels[key] = ch
        Storage.saveDeviceChannel(ch, key: key)
    }

    /// True once we can encrypt to (identity, device) AND present a token for it.
    func deviceChannelReady(_ identity: Data, _ device: UInt8) -> Bool {
        if device == 1, let idx = contactIndex(forIdentity: identity) {
            return state.contacts[idx].sessionEstablished && state.contacts[idx].outboundTokenChain != nil
        }
        let ch = deviceChannel(identity, device)
        return ch.sessionEstablished && ch.outboundChain != nil
    }

    /// One delivery token for a frame to (identity, device); device 1 of a
    /// contact is the legacy chain in `Contact`.
    @MainActor
    func mintToken(forPeer identity: Data, device: UInt8) -> HashChainToken.Token? {
        if device == 1, let idx = contactIndex(forIdentity: identity) {
            return mintV2DeliveryToken(forContactAt: idx)
        }
        let key = DeviceDirectory.Key(identity: identity, device: device)
        guard var ch = devices.channels[key], var chain = ch.outboundChain,
              let token = HashChainToken.nextToken(in: &chain) else { return nil }
        ch.outboundChain = chain
        devices.channels[key] = ch
        Storage.saveDeviceChannel(ch, key: key)
        return token
    }

    @MainActor
    func rollbackToken(forPeer identity: Data, device: UInt8, mintedIndex: Int) {
        if device == 1, let idx = contactIndex(forIdentity: identity) {
            rollbackV2DeliveryToken(forContactAt: idx, mintedIndex: mintedIndex)
            return
        }
        let key = DeviceDirectory.Key(identity: identity, device: device)
        guard var ch = devices.channels[key], var chain = ch.outboundChain,
              chain.nextIndex == mintedIndex + 1 else { return }
        chain.nextIndex = mintedIndex
        ch.outboundChain = chain
        devices.channels[key] = ch
        Storage.saveDeviceChannel(ch, key: key)
    }

    // MARK: - Sending to more than one device

    /// Seal `inner` for the devices of the contact at `idx` OTHER than device
    /// 1 (the caller's own envelope is the device 1 one, exactly as before).
    /// A device whose channel is not ready yet gets the message from the
    /// backlog once it is, and the channel is set up now. Empty for a contact
    /// with a single device.
    @MainActor
    func sealCompanions(forContactAt idx: Int, messageId: Data, inner: Data, ttl: UInt32) -> [OutboxCompanion] {
        guard let session else { return [] }
        let identity = state.contacts[idx].identityPub
        var out: [OutboxCompanion] = []
        for d in devices.devices(of: identity) where d != 1 {
            guard deviceChannelReady(identity, d), let token = mintToken(forPeer: identity, device: d) else {
                Storage.appendBacklog(peer: identity, device: d, messageId: messageId, inner: inner, ttl: ttl)
                ensureDeviceChannel(identity: identity, device: d)
                continue
            }
            do {
                let sealed = try session.encryptSealed(peer: identity, device: d, messageId: messageId, plaintext: inner)
                out.append(OutboxCompanion(device: d, sealedCiphertext: sealed, token: HashChainToken.encode(token)))
            } catch {
                rollbackToken(forPeer: identity, device: d, mintedIndex: token.index)
                Storage.appendBacklog(peer: identity, device: d, messageId: messageId, inner: inner, ttl: ttl)
                ensureDeviceChannel(identity: identity, device: d)
            }
        }
        return out
    }

    /// Put the companion envelopes of one message on the wire. Returns the
    /// number of (relay, envelope) hand-offs.
    @discardableResult
    @MainActor
    func sendCompanions(toPeer identity: Data, companions: [OutboxCompanion], ttl: UInt32) -> Int {
        var n = 0
        for c in companions {
            n += sendSealedToRelays(toPeer: identity, toDevice: c.device, sealedCiphertext: c.sealedCiphertext, ttlSeconds: ttl, baseToken: c.token)
        }
        return n
    }

    /// Retry the companions of an unrelayed entry with fresh tokens.
    @MainActor
    func retryCompanions(of entry: OutboxEntry) {
        guard let companions = entry.companions, !companions.isEmpty else { return }
        for c in companions {
            guard let token = mintToken(forPeer: entry.recipientPeerId, device: c.device) else { continue }
            let count = sendSealedToRelays(
                toPeer: entry.recipientPeerId, toDevice: c.device, sealedCiphertext: c.sealedCiphertext,
                ttlSeconds: UInt32(entry.ttl), baseToken: HashChainToken.encode(token),
            )
            if count == 0 { rollbackToken(forPeer: entry.recipientPeerId, device: c.device, mintedIndex: token.index) }
        }
    }

    /// Send the copies a device was owed once its channel is ready.
    @MainActor
    func flushDeviceBacklog(identity: Data, device: UInt8) {
        guard let session, deviceChannelReady(identity, device) else { return }
        Storage.pruneBacklog()
        for item in Storage.backlog(peer: identity, device: device) {
            guard let token = mintToken(forPeer: identity, device: device) else { return }
            do {
                let sealed = try session.encryptSealed(peer: identity, device: device, messageId: item.messageId, plaintext: item.inner)
                guard persistSession() else {
                    rollbackToken(forPeer: identity, device: device, mintedIndex: token.index)
                    return
                }
                let n = sendSealedToRelays(toPeer: identity, toDevice: device, sealedCiphertext: sealed, ttlSeconds: item.ttl, baseToken: HashChainToken.encode(token))
                if n == 0 {
                    rollbackToken(forPeer: identity, device: device, mintedIndex: token.index)
                    return
                }
                Storage.deleteBacklog(id: item.id)
            } catch {
                rollbackToken(forPeer: identity, device: device, mintedIndex: token.index)
                return
            }
        }
    }

    /// `sentTranscript` to every other device of our own account. `recipient` is
    /// a contact's identity (33 bytes) or a group id (16 bytes). `backlog: false`
    /// is for the chunks of a file: they go through `sendChunkToDevice`, a small
    /// backlog of its own (a catch-up of up to 1024 chunks would not fit).
    @MainActor
    func sendTranscripts(recipient: Data, messageId: Data, sentAt: Date, inner: Data, backlog: Bool = true) {
        guard let own = myIdentityPublicCached else { return }
        let siblings = devices.siblings(ownIdentity: own)
        guard !siblings.isEmpty, let kind = inner.first, SentTranscript.allowedInnerKinds.contains(kind) else { return }
        let t = SentTranscript(messageId: messageId, sentAtMillis: UInt64(sentAt.timeIntervalSince1970 * 1000), recipient: recipient, inner: inner)
        var plain = Data([RelayClient.InnerEnvelopeKind.sentTranscript.rawValue])
        plain.append(t.encode())
        for d in siblings {
            if backlog {
                sendToSibling(device: d, plaintext: plain, messageId: Self.makeMessageId())
            } else {
                guard let own = myIdentityPublicCached else { return }
                sendChunkToDevice(identity: own, device: d, plaintext: plain, messageId: Self.makeMessageId())
            }
        }
    }

    /// Send `plaintext` (kind byte first) to one of our own other devices, now
    /// if its channel is ready, else from the backlog when it is.
    @MainActor
    func sendToSibling(device: UInt8, plaintext: Data, messageId: Data, ttl: UInt32 = 3 * 86_400, allowBacklog: Bool = true) {
        guard let own = myIdentityPublicCached else { return }
        sendToDevice(identity: own, device: device, plaintext: plaintext, messageId: messageId, ttl: ttl, allowBacklog: allowBacklog)
    }

    /// Send `plaintext` (kind byte first) to ONE device of an identity (a contact's
    /// or our own), now if the channel to it is ready, else from the backlog when it is.
    /// True when a relay took the frame now.
    @MainActor
    @discardableResult
    func sendToDevice(identity: Data, device: UInt8, plaintext: Data, messageId: Data, ttl: UInt32 = 3 * 86_400, allowBacklog: Bool = true) -> Bool {
        guard let session else { return false }
        guard deviceChannelReady(identity, device), let token = mintToken(forPeer: identity, device: device) else {
            if allowBacklog { Storage.appendBacklog(peer: identity, device: device, messageId: messageId, inner: plaintext, ttl: ttl) }
            ensureDeviceChannel(identity: identity, device: device)
            return false
        }
        do {
            let sealed = try session.encryptSealed(peer: identity, device: device, messageId: messageId, plaintext: plaintext)
            guard persistSession() else {
                rollbackToken(forPeer: identity, device: device, mintedIndex: token.index)
                return false
            }
            let n = sendSealedToRelays(toPeer: identity, toDevice: device, sealedCiphertext: sealed, ttlSeconds: ttl, baseToken: HashChainToken.encode(token))
            if n == 0 {
                rollbackToken(forPeer: identity, device: device, mintedIndex: token.index)
                if allowBacklog { Storage.appendBacklog(peer: identity, device: device, messageId: messageId, inner: plaintext, ttl: ttl) }
            }
            return n > 0
        } catch {
            rollbackToken(forPeer: identity, device: device, mintedIndex: token.index)
            if allowBacklog { Storage.appendBacklog(peer: identity, device: device, messageId: messageId, inner: plaintext, ttl: ttl) }
            return false
        }
    }

    /// A copy of a file chunk for another device: now when the channel is ready,
    /// else (or when no relay took it) kept in a small backlog of its own. A
    /// catch-up of up to 1024 chunks does not fit the backlog, so a chunk over the
    /// budget is dropped and the reassembler discards the half file; a small file
    /// or voice note arrives after the device came back. The ttl value marks the
    /// chunk items, so they are counted apart from everything else.
    @MainActor
    @discardableResult
    func sendChunkToDevice(identity: Data, device: UInt8, plaintext: Data, messageId: Data) -> Bool {
        if sendToDevice(identity: identity, device: device, plaintext: plaintext, messageId: messageId, ttl: ChunkBacklog.ttl, allowBacklog: false) {
            return true
        }
        let held = Storage.backlog(peer: identity, device: device).filter { $0.ttl == ChunkBacklog.ttl }
        let bytes = held.reduce(0) { $0 + $1.inner.count }
        if held.count < ChunkBacklog.itemsPerDevice, bytes + plaintext.count <= ChunkBacklog.bytesPerDevice {
            Storage.appendBacklog(peer: identity, device: device, messageId: messageId, inner: plaintext, ttl: ChunkBacklog.ttl)
        }
        return false
    }

    /// The chunk copies of a one to one file for the other devices of a contact.
    @MainActor
    func sendChunkCompanions(forContactAt idx: Int, inner: Data) {
        let identity = state.contacts[idx].identityPub
        for d in devices.devices(of: identity) where d != 1 {
            sendChunkToDevice(identity: identity, device: d, plaintext: inner, messageId: Self.makeMessageId())
        }
    }

    /// Send what every ready channel is owed (the maintenance loop; a channel that
    /// is not ready yet is set up).
    @MainActor
    func flushAllDeviceBacklogs() {
        var keys: [DeviceDirectory.Key] = []
        for contact in state.contacts {
            for d in devices.devices(of: contact.identityPub) where !Storage.backlog(peer: contact.identityPub, device: d).isEmpty {
                keys.append(.init(identity: contact.identityPub, device: d))
            }
        }
        if let own = myIdentityPublicCached {
            for d in devices.siblings(ownIdentity: own) where !Storage.backlog(peer: own, device: d).isEmpty {
                keys.append(.init(identity: own, device: d))
            }
        }
        for k in keys {
            if deviceChannelReady(k.identity, k.device) { flushDeviceBacklog(identity: k.identity, device: k.device) }
            else if k.device != 1 { ensureDeviceChannel(identity: k.identity, device: k.device) }
        }
    }

    /// Tell our other devices which conversation we have read up to.
    @MainActor
    func sendReadSync(scope: Data, upTo: Data?, at date: Date = Date()) {
        guard let own = myIdentityPublicCached, !devices.siblings(ownIdentity: own).isEmpty else { return }
        let sync = ReadSync(scope: scope, upToMessageId: upTo ?? Data(count: 16), readAtMillis: UInt64(date.timeIntervalSince1970 * 1000))
        var plain = Data([RelayClient.InnerEnvelopeKind.readSync.rawValue])
        plain.append(sync.encode())
        for d in devices.siblings(ownIdentity: own) { sendToSibling(device: d, plaintext: plain, messageId: Self.makeMessageId(), ttl: 86_400) }
    }

    // MARK: - Setting up a channel to a device

    /// Make sure a bundle exchange with (identity, device) is under way
    /// (at most one request per 10 minutes per device).
    @MainActor
    func ensureDeviceChannel(identity: Data, device: UInt8) {
        guard !deviceChannelReady(identity, device) else { return }
        let key = DeviceDirectory.Key(identity: identity, device: device)
        // A device a contact's list names but that never answers (a phantom entry
        // costs us a bundle request every ten minutes and a backlog) is given up
        // after a week; the next list that names it anew starts over.
        let wanted = deviceChannelWantedSince[key] ?? Date()
        deviceChannelWantedSince[key] = wanted
        if DeviceChannelPolicy.shouldGiveUp(wantedSince: wanted, now: Date()) {
            Storage.deleteBacklog(peer: identity, device: device)
            return
        }
        if let last = deviceBundleRequestedAt[key], Date().timeIntervalSince(last) < 600 { return }
        deviceBundleRequestedAt[key] = Date()
        requestBundleWithHashcash(fromPeer: identity, device: device)
    }

    /// A device-addressed BUNDLE_REQUEST arrived (version 4 only: a device other
    /// than 1 asks, or one of our own devices asks). Serve our bundle and our
    /// chain, and ask for theirs if we have no session yet. Strict gates: the
    /// asker must be a device of the list we hold for that identity.
    @MainActor
    func handleDeviceBundleRequest(from peer: Data, device d: UInt8) {
        guard let session, let own = myIdentityPublicCached else { return }
        let isOwn = peer == own
        if isOwn {
            guard devices.siblings(ownIdentity: own).contains(d) else { return }
        } else {
            guard !isIdentityBlocked(peer), contactIndex(forIdentity: peer) != nil,
                  devices.devices(of: peer).contains(d) else { return }
        }
        let ch = deviceChannel(peer, d)
        if let last = ch.lastBundleServedAt, Date().timeIntervalSince(last) < Contact.chainServeCooldown { return }
        do {
            // Device qualified: the PreKey message that answers this bundle comes from device `d`, and the session
            // replacement guard (PROTOCOL 11.8) keys its window by (identity, device).
            let bundle = try session.publishBundle(for: Session.peerReference(identity: peer, device: d, forceQualified: d != 1))
            broadcastToRelays(supporting: d) { $0.sendBundle(toPeer: peer, toDevice: d, bundle: bundle) }
            mutateDeviceChannel(peer, d) { $0.lastBundleServedAt = Date() }
            persistSession()
            maybeServePendingDeviceChain(peer: peer, device: d)
            if !deviceChannel(peer, d).sessionEstablished { requestBundleWithHashcash(fromPeer: peer, device: d) }
        } catch {
            pzLog("[pizzini] publishBundle for a device failed: \(error)")
        }
    }

    /// A device-addressed BUNDLE_RESPONSE arrived: start the session with that device.
    @MainActor
    func handleDeviceBundle(from peer: Data, device d: UInt8, bundle: Data) {
        guard let session, let own = myIdentityPublicCached else { return }
        let isOwn = peer == own
        if isOwn {
            guard devices.siblings(ownIdentity: own).contains(d) else { return }
        } else {
            guard !isIdentityBlocked(peer), contactIndex(forIdentity: peer) != nil,
                  devices.devices(of: peer).contains(d) else { return }
        }
        // The bundle must be the bundle OF the device that sent it.
        guard Session.bundleDevice(bundle) == d else { return }
        guard !BundleReplayGuard.shared.wasUsed(bundle, peer: peer) else { return }
        do {
            try session.initiateSession(peerIdentity: peer, bundle: bundle)
            BundleReplayGuard.shared.markUsed(bundle, peer: peer)
            guard persistSession() else { return }
            mutateDeviceChannel(peer, d) { $0.sessionEstablished = true }
            maybeServePendingDeviceChain(peer: peer, device: d)
            flushDeviceBacklog(identity: peer, device: d)
        } catch {
            pzLog("[pizzini] initiateSession with a device failed: \(error)")
        }
    }

    /// Serve (or finish serving) our delivery-token chain to (peer, device).
    @MainActor
    func maybeServePendingDeviceChain(peer: Data, device d: UInt8) {
        let ch = deviceChannel(peer, d)
        guard ch.sessionEstablished, ch.lastBundleServedAt != nil, ch.lastChainServedAt == nil else { return }
        serveDeviceChain(peer: peer, device: d)
    }

    @MainActor
    func serveDeviceChain(peer: Data, device d: UInt8) {
        guard let session, deviceChannel(peer, d).sessionEstablished else { return }
        let chain = HashChainToken.mintChain()
        let shipped = ChainIssuance.issue(
            chain: chain, owner: peer, device: d, storage: SQLiteStorage.shared, relays: chainIssuanceRelays(),
        ) {
            var inner = Data([RelayClient.InnerEnvelopeKind.chainSeedDelivery.rawValue])
            inner.append(HashChainToken.encodeSeedDelivery(chain))
            do {
                let sealed = try session.encryptSealed(peer: peer, device: d, messageId: Self.makeMessageId(), plaintext: inner)
                guard persistSession() else { return false }
                // No relay that can address the device means the seed went nowhere.
                return broadcastToRelays(supporting: d) { $0.sendChainSeedFrame(toPeer: peer, toDevice: d, sealedCiphertext: sealed) } > 0
            } catch {
                pzLog("[pizzini] chain seed for a device failed: \(error)")
                return false
            }
        }
        if shipped { mutateDeviceChannel(peer, d) { $0.lastChainServedAt = Date() } }
    }

    /// A chain seed arrived from (peer, device). Device 1 of a contact is the
    /// legacy path; everything else installs into the directory.
    @MainActor
    func installDeviceChain(payload: Data, peer: Data, device d: UInt8) {
        // The root check runs off the main actor, installs keep arrival order.
        HashChainToken.decodeSeedDeliveryOffMain(payload) { [weak self] chain in
            guard let chain else { return }
            self?.installVerifiedDeviceChain(chain, peer: peer, device: d)
        }
    }

    @MainActor
    private func installVerifiedDeviceChain(_ chain: HashChainToken.Chain, peer: Data, device d: UInt8) {
        // The root check hopped off the main actor; the contact may have been removed or the
        // state wiped meanwhile, and installing now would write a channel back into an empty state.
        guard let own = myIdentityPublicCached, session != nil else { return }
        if peer == own {
            guard devices.siblings(ownIdentity: own).contains(d) else { return }
        } else {
            guard contactIndex(forIdentity: peer) != nil, devices.devices(of: peer).contains(d) else { return }
        }
        mutateDeviceChannel(peer, d) { $0.outboundChain = chain }
        flushDeviceBacklog(identity: peer, device: d)
        if peer != myIdentityPublicCached, let idx = contactIndex(forIdentity: peer) {
            drainPendingV2Sends(forContactAt: idx)
        }
    }

    /// A ratchet failure on a device other than 1: drop that device's session
    /// and set the channel up again (rate limited like a bundle request).
    @MainActor
    func resetDeviceChannel(identity: Data, device: UInt8) {
        guard let session else { return }
        try? session.forgetPeer(peerIdentity: identity, device: device)
        persistSession()
        mutateDeviceChannel(identity, device) { $0.sessionEstablished = false; $0.outboundChain = nil; $0.lastChainServedAt = nil }
        ensureDeviceChannel(identity: identity, device: device)
    }

    // MARK: - Device lists

    /// Receiver of a `deviceList` envelope, for a contact (`contactIdx` set) or
    /// for our own account. The sealed-sender identity and device are verified
    /// by the store (including the receive gate) before this runs.
    @MainActor
    func handleDeviceListEnvelope(payload: Data, from received: Session.SealedReceived) {
        guard let own = myIdentityPublicCached else { return }
        guard let signed = SignedDeviceList.decode(payload) else {
            diagLog("devices", "deviceList MALFORMED from \(short(received.peer))")
            return
        }
        let owner = received.peer
        let isOwn = owner == own
        if !isOwn, contactIndex(forIdentity: owner) == nil { return }
        guard let session, let ownKey = try? session.devicePublic() else { return }
        let decision = DeviceListPolicy.decide(
            incoming: signed,
            owner: owner,
            senderDevice: received.device,
            hasList: devices.lists[owner] != nil,
            currentDevices: devices.devices(of: owner),
            ownIdentity: own,
            ownDevice: myDeviceID,
            ownDeviceKey: ownKey,
            core: { list in
                // The sender's own copy of this list may already have been adopted
                // from an envelope that carried it; adopting it again is "stale".
                do {
                    try session.applyDeviceList(owner: owner, signed: list.encode())
                    return .applied
                } catch { return DeviceListPolicy.CoreAnswer(error) }
            },
        )
        switch decision {
        case .accept:
            applyAcceptedDeviceList(signed, owner: owner)
        case .removedFromAccount:
            diagLog("devices", "own device list no longer names this device; removing this device")
            wipeAfterRemovalFromAccount()
        case .primaryKeyNotListed:
            diagLog("devices", "newer own list adopted; it does not name this primary's key, publishing it")
            applyAcceptedDeviceList(signed, owner: owner)
            ensureOwnDeviceList()
        case .ignoreStale:
            diagLog("devices", "deviceList stale from \(short(owner)); ignored")
            // The core may have adopted this very list from an envelope that
            // carried it, without the host having stored it yet.
            syncDeviceListFromCore(owner: owner)
        case .reject(let reason):
            diagLog("devices", "deviceList REJECTED (\(reason.rawValue)) from \(short(owner))")
            if reason == .listKeyChanged, !isOwn, let idx = contactIndex(forIdentity: owner) {
                appendSystem(
                    String(localized: "\(state.contacts[idx].displayName) sent a device list that does not match the one this chat trusts. It was ignored.", comment: "System line shown inside a one-to-one chat when the contact's device list was signed by a different key than the one this device saved earlier. The placeholder is the contact's name"),
                    to: idx,
                )
            }
        }
    }

    @MainActor
    func applyAcceptedDeviceList(_ signed: SignedDeviceList, owner: Data) {
        guard let own = myIdentityPublicCached else { return }
        let isOwn = owner == own
        let after = Set(signed.list.deviceIDs)
        // A device id that stays but whose key changed is a different device: treated as the old
        // one removed and a new one added (its session, channel and chains go). Device 1 is left
        // alone (see `DeviceListTransition`).
        let transition = DeviceListTransition.compute(before: devices.lists[owner]?.list.devices, after: signed.list)
        guard Storage.saveDeviceList(signed, for: owner) else { return }
        devices.lists[owner] = signed
        let removed = transition.removed
        let added = transition.added
        if isOwn, myDeviceID == 1, let maxID = signed.list.deviceIDs.max() {
            // Ids are handed out lowest first and never again, so every id up to the highest one in the
            // newest list has been assigned: a restored primary must not reuse one its backup did not know.
            session?.raiseAssignedWatermark(maxID)
            // Learning the newest own list ends the wait of a restored primary.
            endRestoreWait()
        }
        if isOwn {
            var rows = devices.ownDevices
            rows.removeAll { !after.contains($0.id) }
            for d in signed.list.devices where !rows.contains(where: { $0.id == d.id }) {
                rows.append(.init(id: d.id, name: Self.defaultDeviceName(d.id), addedAt: Self.ownDeviceAddedAt(d.addedAt), isLocal: d.id == myDeviceID))
            }
            devices.ownDevices = rows.sorted { $0.id < $1.id }
            Storage.saveOwnDevices(devices.ownDevices)
        }
        applyDeviceGates()
        for d in removed {
            // The removed device still holds the seed of the chain we issued to it: withdraw that chain.
            revokeIssuedChains(of: owner, device: d)
            try? session?.forgetPeer(peerIdentity: owner, device: d)
            let key = DeviceDirectory.Key(identity: owner, device: d)
            devices.channels[key] = nil
            deviceBundleRequestedAt[key] = nil
            Storage.deleteDeviceChannel(key: key)
            // The device's sender-key chain in every group goes with it (13.9).
            for g in state.groups.indices where state.groups[g].deviceDistributionIds[owner]?[d] != nil {
                state.groups[g].forgetDeviceChain(of: owner, device: d)
                Storage.upsertGroup(state.groups[g])
            }
        }
        persistSession()
        for d in added { deviceChannelWantedSince[.init(identity: owner, device: d)] = nil }
        for d in added where d != myDeviceID || !isOwn { ensureDeviceChannel(identity: owner, device: d) }
        if isOwn {
            if !added.isEmpty || !removed.isEmpty {
                let text = String(localized: "Your linked devices changed.", comment: "System line shown inside every chat when the list of devices linked to your own account changed")
                for i in state.contacts.indices { appendSystem(text, to: i) }
            }
        } else if let idx = contactIndex(forIdentity: owner) {
            let name = state.contacts[idx].displayName
            if !added.isEmpty {
                appendSystem(String(localized: "\(name) added a device.", comment: "System line shown inside a one-to-one chat when this contact linked another device to their account. The placeholder is the contact's name"), to: idx)
            }
            if !removed.isEmpty {
                appendSystem(String(localized: "\(name) removed a device.", comment: "System line shown inside a one-to-one chat when this contact removed a device from their account. The placeholder is the contact's name"), to: idx)
            }
        }
        flushHeldMessages()
        reconnectIfProtocolChanged()
        // Envelopes refused only because this list was not known yet.
        retryGatedFrames()
    }

    /// The first time a device other than 1 appears, relays dialled with
    /// version 3 must be dialled again with version 4 (a version 3 connection
    /// cannot address a second device).
    @MainActor
    func reconnectIfProtocolChanged() {
        guard needsRelayProtocolV4, readyRelays.contains(where: { $0.wireVersion == 3 }) else { return }
        redialRelaysAfterHandled()
    }

    static func defaultDeviceName(_ id: UInt8) -> String {
        String(localized: "Device \(Int(id))", comment: "Default name of a linked device in the list of devices. The placeholder is the device number")
    }

    /// This device was removed from the account by device 1: erase it. The
    /// same cryptographic erasure as the duress wipe, for this device only.
    @MainActor
    func wipeAfterRemovalFromAccount() {
        duressWipe()
    }

    /// Send our current signed list to the contact at `idx` (every device of
    /// it). No-op without a published list.
    @MainActor
    func sendCurrentDeviceList(toContactAt idx: Int) {
        guard let own = myIdentityPublicCached, let signed = devices.lists[own], myDeviceID == 1,
              state.contacts[idx].sessionEstablished else { return }
        sendDeviceList(signed, toContactAt: idx)
    }

    @MainActor
    func sendDeviceList(_ signed: SignedDeviceList, toContactAt idx: Int) {
        guard let session else { return }
        // An older app would show an unknown message type: lists go only to contacts
        // that have shown they understand device keys (a proof on an envelope, or a list).
        guard session.peerUnderstandsDeviceKeys(identity: state.contacts[idx].identityPub) else {
            diagLog("devices", "deviceList for \(short(state.contacts[idx].identityPub)) not sent: contact has not shown device-key support")
            return
        }
        ownListSentTo[state.contacts[idx].identityPub] = signed.list.counter
        listOffers.contacts[state.contacts[idx].identityPub] = Date()
        var inner = Data([RelayClient.InnerEnvelopeKind.deviceList.rawValue])
        inner.append(signed.encode())
        let messageId = Self.makeMessageId()
        let contact = state.contacts[idx]
        // Device 1 of the contact, as for any housekeeping message.
        if let token = mintV2DeliveryToken(forContactAt: idx) {
            do {
                let sealed = try session.encryptSealed(peer: contact.identityPub, messageId: messageId, plaintext: inner)
                if persistSession() {
                    let wire = HashChainToken.encode(token)
                    let companions = sealCompanions(forContactAt: idx, messageId: messageId, inner: inner, ttl: contact.ttlSeconds)
                    var entry = OutboxEntry(
                        messageId: messageId, recipientPeerId: contact.identityPub, sealedCiphertext: sealed, token: wire,
                        ttl: TimeInterval(7 * 86_400), sentAt: Date(), retries: 0, deliveredAt: nil, failedAt: nil, relayedAt: nil,
                        companions: companions.isEmpty ? nil : companions,
                    )
                    outbox.entries[messageId] = entry
                    Storage.upsertOutboxEntry(entry)
                    let n = sendSealedToRelays(toPeer: contact.identityPub, sealedCiphertext: sealed, ttlSeconds: 7 * 86_400, baseToken: wire)
                    sendCompanions(toPeer: contact.identityPub, companions: companions, ttl: 7 * 86_400)
                    if n > 0 {
                        entry.relayedAt = Date()
                        entry.token = Data()
                        entry.companions = entry.companions?.map { var c = $0; c.token = Data(); return c }
                        outbox.entries[messageId] = entry
                        Storage.upsertOutboxEntry(entry)
                    }
                } else {
                    rollbackV2DeliveryToken(forContactAt: idx, mintedIndex: token.index)
                }
            } catch {
                rollbackV2DeliveryToken(forContactAt: idx, mintedIndex: token.index)
            }
        } else {
            // No chain yet: the list goes with the chain serve that is coming.
            diagLog("devices", "deviceList for \(short(contact.identityPub)) deferred (no chain)")
        }
    }

    // MARK: Primary: changing our own list

    /// Lowest device id (2 to 5) that was never assigned to a device and is not
    /// in our list; nil when the account is full. An id that was ever assigned is
    /// never handed out again (a removed device's id stays burnt), so a new
    /// device can never inherit the session, backlog or list entry of an old one.
    func nextFreeDeviceID() -> UInt8? {
        guard let own = myIdentityPublicCached, let session else { return nil }
        return session.nextFreeDeviceID(inUse: devices.devices(of: own))
    }

    /// True when no device id is left: four linked devices were assigned over the
    /// life of this identity (some of them may have been removed since). Only a
    /// new identity gives a fresh set of ids.
    var deviceIDsExhausted: Bool {
        myDeviceID == 1 && nextFreeDeviceID() == nil
    }

    /// The entries of our next list: what the current list names, with device 1
    /// always carrying THIS device's current key (a restored or transferred
    /// primary has a new one), minus `removing`.
    func ownListEntries(removing: Set<UInt8>, deviceKey: Data) -> [DeviceList.Entry] {
        guard let own = myIdentityPublicCached else { return [] }
        return DeviceListTransition.ownEntries(
            current: devices.lists[own]?.list.devices, removing: removing, deviceKey: deviceKey,
            now: UInt64(Date().timeIntervalSince1970),
        )
    }

    /// Publish a new list (device 1 only): `adding` a device with `name` and the
    /// public key it showed, and/or `removing` devices. Signs it (identity key and
    /// list key), adopts it, tells every contact and every device of ours (old
    /// and new, so a removed device learns it was removed), and drops the
    /// session, channel and backlog of every removed device. A removal also rebuilds
    /// the relay connections, so every relay sees the new list at once, and opens
    /// the window in which the list is offered again (`OwnListRemoval.swift`).
    /// Once the core holds the new list the list is sent even if the database
    /// refuses to store it (`publishedNotSaved`): stopping there would leave
    /// contacts and the removed device on the old list.
    @discardableResult
    @MainActor
    func publishOwnDeviceList(adding: (id: UInt8, name: String, devicePub: Data)? = nil, removing requested: Set<UInt8> = [], preSigned: SignedDeviceList? = nil) -> DeviceListPublishResult {
        guard myDeviceID == 1, let session, let own = myIdentityPublicCached,
              let myKey = try? session.devicePublic() else { return .failed }
        // Whatever list a restored primary publishes while it still waits for its devices is built from the backup's copy, so
        // no path (a removal by hand, linking) may bring back a device the backup names but nobody has proven since.
        var removing = requested
        var endsRestoreWait = false
        var restoreReportToStore: RestoreReport?
        if Storage.primaryRestoreWaitSince() != nil, !session.ownDeviceKeyListed() {
            let plan = restoreFallbackPlan(own: own)
            // A list signed earlier names the backup's devices byte for byte; it cannot be published without them.
            if preSigned != nil, !plan.removing.isEmpty { return .failed }
            removing.formUnion(plan.removing)
            endsRestoreWait = true
            let linked = Set(devices.devices(of: own)).filter(RestoreProofCodec.isLinkedID)
            if !linked.isEmpty {
                restoreReportToStore = RestoreReport(kept: linked.subtracting(removing).sorted(), dropped: linked.intersection(removing).sorted())
            }
        }
        var entries = ownListEntries(removing: removing, deviceKey: myKey)
        if let adding {
            guard !entries.contains(where: { $0.id == adding.id }), entries.count < DeviceList.maxDevices else { return .failed }
            entries.append(.init(id: adding.id, addedAt: UInt64(Date().timeIntervalSince1970), devicePub: adding.devicePub))
        }
        entries.sort { $0.id < $1.id }
        let signed: SignedDeviceList
        if let preSigned {
            // A list signed earlier (the one the new device already holds) is
            // published byte for byte, but only if it still names exactly what we add.
            guard preSigned.list.deviceIDs == entries.map(\.id),
                  preSigned.list.devices.map(\.devicePub) == entries.map(\.devicePub) else { return .failed }
            signed = preSigned
        } else {
            guard let fresh = try? SignedDeviceList.sign(counter: session.nextListCounter(), entries: entries, with: session) else { return .failed }
            signed = fresh
        }
        // The core is the judge of the counter, the signatures and the pinned key.
        do { try session.applyDeviceList(owner: own, signed: signed.encode()) }
        catch { diagLog("devices", "own list not adopted: \(error)"); return .failed }
        // The attestation of this very list (docs/PROTOCOL.md 11.12); nil without a post-quantum list key (an old store).
        let pqObject = session.signPQAttestation(list: signed.encode())
        let oldIDs = Set(devices.devices(of: own))
        // The core holds the list now: a failed write must not end the publication here (it is written again by the maintenance loop).
        let stored = listOffers.saveList(signed, own)
        listOffers.listUnsaved = !stored
        if !stored { diagLog("devices", "own list adopted but not stored; sending it and storing it again later") }
        devices.lists[own] = signed
        if let adding { session.markDeviceAssigned(adding.id) }
        var rows = devices.ownDevices
        if rows.isEmpty {
            rows = [.init(id: 1, name: Self.defaultPrimaryName, addedAt: Self.ownDeviceAddedAt(entries.first?.addedAt ?? 0), isLocal: true)]
        }
        rows.removeAll { !Set(signed.list.deviceIDs).contains($0.id) }
        if let adding { rows.append(.init(id: adding.id, name: adding.name, addedAt: Date(), isLocal: false)) }
        devices.ownDevices = rows.sorted { $0.id < $1.id }
        Storage.saveOwnDevices(devices.ownDevices)
        applyDeviceGates()
        for idx in state.contacts.indices where !isIdentityBlocked(state.contacts[idx].identityPub) {
            sendDeviceList(signed, toContactAt: idx)
            offerPQDeviceList(toContactAt: idx)
        }
        var plain = Data([RelayClient.InnerEnvelopeKind.deviceList.rawValue])
        plain.append(signed.encode())
        for d in oldIDs.union(signed.list.deviceIDs).subtracting([1]) {
            sendToSibling(device: d, plaintext: plain, messageId: Self.makeMessageId(), ttl: 7 * 86_400)
            listOffers.siblings[d] = Date()
        }
        // Our linked devices pin the attestation of the account like a contact does, so a classical list alone no longer moves
        // them: the device that was removed gets the attested list too, it is how it learns that it must erase itself.
        if let pqObject { sendPQDeviceListToSiblings(pqObject, deviceIDs: Array(oldIDs.union(signed.list.deviceIDs))) }
        for d in removing where d != 1 {
            // The notice above is encrypted by now (a device without a ready channel
            // gets nothing). Drop what we hold for the removed device: its libsignal
            // session, its channel row, its backlog. Its id is never reused.
            revokeIssuedChains(of: own, device: d)
            try? session.forgetPeer(peerIdentity: own, device: d)
            let key = DeviceDirectory.Key(identity: own, device: d)
            devices.channels[key] = nil
            deviceBundleRequestedAt[key] = nil
            deviceChannelWantedSince[key] = nil
            siblingLastHeard[d] = nil
            linkWatch[d] = nil
            Storage.deleteDeviceChannel(key: key)
        }
        if signed.list.devices.count > 1 || !removing.isEmpty || adding != nil {
            let text = String(localized: "Your linked devices changed.", comment: "System line shown inside every chat when the list of devices linked to your own account changed")
            for i in state.contacts.indices { appendSystem(text, to: i) }
        }
        persistSession()
        if endsRestoreWait {
            if let restoreReportToStore {
                Storage.setRestoreReport(restoreReportToStore)
                restoreReport = restoreReportToStore
            }
            endRestoreWait()
        }
        if removing.isEmpty {
            reconnectIfProtocolChanged()
        } else {
            // The HELLO of every relay carries the newest list: a relay that sees it takes route and push token from the removed
            // device. After the session was stored, so the HELLO reads the list just adopted.
            listOffers.openRemovalWindow()
            redialRelaysAfterHandled()
        }
        return stored ? .published : .publishedNotSaved
    }

    static var defaultPrimaryName: String {
        String(localized: "This device", comment: "Name of the primary device in the list of linked devices")
    }

    @discardableResult
    @MainActor
    func removeLinkedDevice(_ id: UInt8) -> DeviceListPublishResult {
        guard id != 1 else { return .failed }
        return publishOwnDeviceList(removing: [id])
    }

    @discardableResult
    @MainActor
    func removeAllOtherDevices() -> DeviceListPublishResult {
        guard let own = myIdentityPublicCached else { return .failed }
        let others = Set(devices.devices(of: own)).subtracting([1])
        guard !others.isEmpty else { return .failed }
        return publishOwnDeviceList(removing: others)
    }

    // MARK: - Receiving what a sibling sent

    /// Dispatch for an envelope whose verified sender is OUR OWN identity.
    @MainActor
    func handleSiblingEnvelope(_ received: Session.SealedReceived, kind: RelayClient.InnerEnvelopeKind, payload: Data) {
        guard let own = myIdentityPublicCached else { return }
        // The envelope carried a proof by that device's listed key: the device is live.
        siblingLastHeard[received.device] = Date()
        noteRestoreProof(received.device)
        offerListToSiblingIfDue(received.device)
        if received.device == 1 { confirmLinkedIfPending() }
        switch kind {
        case .deviceList:
            handleDeviceListEnvelope(payload: payload, from: received)
        case .pqDeviceList:
            handlePQDeviceListEnvelope(payload: payload, from: received)
        case .sentTranscript:
            guard DeviceReceiveRules.isOwnSibling(sender: received.peer, senderDevice: received.device, ownIdentity: own, ownDevice: myDeviceID, ownDevices: devices.devices(of: own)) else { return }
            handleSentTranscript(payload)
        case .readSync:
            guard DeviceReceiveRules.isOwnSibling(sender: received.peer, senderDevice: received.device, ownIdentity: own, ownDevice: myDeviceID, ownDevices: devices.devices(of: own)) else { return }
            handleReadSync(payload)
        case .accountSync:
            guard DeviceReceiveRules.isOwnSibling(sender: received.peer, senderDevice: received.device, ownIdentity: own, ownDevice: myDeviceID, ownDevices: devices.devices(of: own)) else { return }
            handleAccountSync(payload)
        case .groupOp:
            // Group state of our own account, mirrored from another device (13.9).
            guard DeviceReceiveRules.isOwnSibling(sender: received.peer, senderDevice: received.device, ownIdentity: own, ownDevice: myDeviceID, ownDevices: devices.devices(of: own)) else { return }
            handleSiblingGroupEnvelope(kind: kind, payload: payload)
        case .chainSeedDelivery:
            installDeviceChain(payload: payload, peer: own, device: received.device)
        default:
            // Nothing else is meaningful between two devices of one account.
            diagLog("devices", "ignored kind \(kind) from a sibling device")
        }
    }

    // MARK: - Relay protocol detection

    /// Record what a STATUS answer or a closed connection taught about the
    /// relay's protocol version (see `RelayWireDecision`).
    @MainActor
    func noteRelayProtocol(host: String, _ observation: RelayWireDecision.Observation) {
        let before = relayWire[host] ?? .init()
        relayWire[host] = RelayWireDecision.update(before, after: observation, now: Date())
        diagLog("relay", "protocol knowledge for a relay: \(observation) -> \(String(describing: relayWire[host]))")
    }

    /// The HELLO version for the next connection to `host`.
    func helloVersion(forHost host: String) -> UInt8 {
        // A relay with pinned channel keys is one that has the post-quantum channel, hence also version 4: ask for version 5,
        // which `RelayClient` turns into 4 when the account has no `Q_id` (docs/PROTOCOL.md 7.14.5).
        if !RelayChannelKeys.keys(forHost: host).isEmpty { return 5 }
        if myDeviceID != 1 { return 4 }   // a linked device has no version 3 form
        let mode = RelayWireDecision.nextMode(needsV4: needsRelayProtocolV4, knowledge: relayWire[host] ?? .init(), now: Date())
        return mode == .v4 ? 4 : 3
    }
}

/// The small backlog for copies of file chunks (a catch-up of a whole file does
/// not fit the device backlog). The ttl value marks such items, so they are
/// counted apart and a chunk cannot push a list or an account sync out.
enum ChunkBacklog {
    static let ttl: UInt32 = 6 * 3600
    static let itemsPerDevice = 32
    static let bytesPerDevice = 32 * 64 * 1024 + 4096
}
