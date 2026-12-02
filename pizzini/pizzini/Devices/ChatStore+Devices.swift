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

    /// Make the libsignal store agree with the verified device lists: the
    /// local device id, our own other devices, and every contact that has a
    /// list. A contact without a list keeps the store's default (device 1).
    func applyDeviceGates() {
        guard let session, let own = myIdentityPublicCached else { return }
        if (try? session.localDevice()) != devices.localDevice {
            do { try session.setLocalDevice(devices.localDevice) }
            catch { pzLog("[pizzini] could not set the local device id: \(error)") }
        }
        if devices.lists[own] != nil || devices.localDevice != 1 {
            try? session.setPeerDevices(identity: own, devices: devices.siblings(ownIdentity: own))
        }
        for (identity, signed) in devices.lists where identity != own {
            try? session.setPeerDevices(identity: identity, devices: signed.list.deviceIDs)
        }
    }

    var myDeviceID: UInt8 { devices.localDevice }

    /// Relay protocol 4 is spoken when a device other than 1 exists anywhere
    /// we talk, or this install is not device 1 (see `RelayWireDecision`).
    var needsRelayProtocolV4: Bool {
        guard let own = myIdentityPublicCached else { return false }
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

    /// `sentTranscript` to every other device of our own account.
    @MainActor
    func sendTranscripts(recipient: Data, messageId: Data, sentAt: Date, inner: Data) {
        guard let own = myIdentityPublicCached else { return }
        let siblings = devices.siblings(ownIdentity: own)
        guard !siblings.isEmpty, let kind = inner.first, SentTranscript.allowedInnerKinds.contains(kind) else { return }
        let t = SentTranscript(messageId: messageId, sentAtMillis: UInt64(sentAt.timeIntervalSince1970 * 1000), recipient: recipient, inner: inner)
        var plain = Data([RelayClient.InnerEnvelopeKind.sentTranscript.rawValue])
        plain.append(t.encode())
        for d in siblings { sendToSibling(device: d, plaintext: plain, messageId: Self.makeMessageId()) }
    }

    /// Send `plaintext` (kind byte first) to one of our own other devices, now
    /// if its channel is ready, else from the backlog when it is.
    @MainActor
    func sendToSibling(device: UInt8, plaintext: Data, messageId: Data, ttl: UInt32 = 3 * 86_400) {
        guard let own = myIdentityPublicCached, let session else { return }
        guard deviceChannelReady(own, device), let token = mintToken(forPeer: own, device: device) else {
            Storage.appendBacklog(peer: own, device: device, messageId: messageId, inner: plaintext, ttl: ttl)
            ensureDeviceChannel(identity: own, device: device)
            return
        }
        do {
            let sealed = try session.encryptSealed(peer: own, device: device, messageId: messageId, plaintext: plaintext)
            guard persistSession() else {
                rollbackToken(forPeer: own, device: device, mintedIndex: token.index)
                return
            }
            let n = sendSealedToRelays(toPeer: own, toDevice: device, sealedCiphertext: sealed, ttlSeconds: ttl, baseToken: HashChainToken.encode(token))
            if n == 0 { rollbackToken(forPeer: own, device: device, mintedIndex: token.index) }
        } catch {
            rollbackToken(forPeer: own, device: device, mintedIndex: token.index)
            Storage.appendBacklog(peer: own, device: device, messageId: messageId, inner: plaintext, ttl: ttl)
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
            let bundle = try session.publishBundle()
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
        broadcastToRelays {
            $0.sendRegisterChain(
                chainID: HashChainToken.relayScopedChainID(baseChainID: chain.chainID, relayNamespace: $0.deliveryTokenNamespace),
                root: chain.root, length: UInt32(chain.length),
            )
        }
        var inner = Data([RelayClient.InnerEnvelopeKind.chainSeedDelivery.rawValue])
        inner.append(HashChainToken.encodeSeedDelivery(chain))
        do {
            let sealed = try session.encryptSealed(peer: peer, device: d, messageId: Self.makeMessageId(), plaintext: inner)
            guard persistSession() else { return }
            broadcastToRelays(supporting: d) { $0.sendChainSeedFrame(toPeer: peer, toDevice: d, sealedCiphertext: sealed) }
            mutateDeviceChannel(peer, d) { $0.lastChainServedAt = Date() }
        } catch {
            pzLog("[pizzini] chain seed for a device failed: \(error)")
        }
    }

    /// A chain seed arrived from (peer, device). Device 1 of a contact is the
    /// legacy path; everything else installs into the directory.
    @MainActor
    func installDeviceChain(payload: Data, peer: Data, device d: UInt8) {
        guard let chain = HashChainToken.decodeSeedDelivery(payload) else { return }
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
        let decision = DeviceListPolicy.decide(
            incoming: signed,
            owner: owner,
            senderDevice: received.device,
            currentCounter: devices.lists[owner]?.list.counter,
            currentDevices: devices.devices(of: owner),
            ownIdentity: own,
            ownDevice: myDeviceID,
            verify: { $0.verify(identity: $1) },
        )
        switch decision {
        case .accept:
            applyAcceptedDeviceList(signed, owner: owner)
        case .removedFromAccount:
            diagLog("devices", "own device list no longer names this device; removing this device")
            wipeAfterRemovalFromAccount()
        case .ignoreStale:
            diagLog("devices", "deviceList stale from \(short(owner)); ignored")
        case .reject(let reason):
            diagLog("devices", "deviceList REJECTED (\(reason.rawValue)) from \(short(owner))")
        }
    }

    @MainActor
    func applyAcceptedDeviceList(_ signed: SignedDeviceList, owner: Data) {
        guard let own = myIdentityPublicCached else { return }
        let isOwn = owner == own
        let before = Set(devices.devices(of: owner))
        let after = Set(signed.list.deviceIDs)
        guard Storage.saveDeviceList(signed, for: owner) else { return }
        devices.lists[owner] = signed
        let removed = before.subtracting(after).sorted()
        let added = after.subtracting(before).sorted()
        if isOwn {
            var rows = devices.ownDevices
            rows.removeAll { !after.contains($0.id) }
            for d in signed.list.devices where !rows.contains(where: { $0.id == d.id }) {
                rows.append(.init(id: d.id, name: Self.defaultDeviceName(d.id), addedAt: Date(timeIntervalSince1970: TimeInterval(d.addedAt)), isLocal: d.id == myDeviceID))
            }
            devices.ownDevices = rows.sorted { $0.id < $1.id }
            Storage.saveOwnDevices(devices.ownDevices)
        }
        applyDeviceGates()
        for d in removed {
            try? session?.forgetPeer(peerIdentity: owner, device: d)
            let key = DeviceDirectory.Key(identity: owner, device: d)
            devices.channels[key] = nil
            deviceBundleRequestedAt[key] = nil
            Storage.deleteDeviceChannel(key: key)
        }
        persistSession()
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
    }

    /// The first time a device other than 1 appears, relays dialled with
    /// version 3 must be dialled again with version 4 (a version 3 connection
    /// cannot address a second device).
    @MainActor
    func reconnectIfProtocolChanged() {
        guard needsRelayProtocolV4, readyRelays.contains(where: { $0.wireVersion == 3 }) else { return }
        connectRelay()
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

    /// Lowest device id (2 to 5) not in our list, or nil when the account is full.
    func nextFreeDeviceID() -> UInt8? {
        guard let own = myIdentityPublicCached else { return nil }
        let used = Set(devices.devices(of: own))
        return (2...Session.maxDevices).first { !used.contains($0) }
    }

    /// Publish a new list (device 1 only): `adding` a device with `name`, and/or
    /// `removing` devices. Signs it, stores it, tells every contact and every
    /// device of ours (old and new, so a removed device learns it was removed).
    @discardableResult
    @MainActor
    func publishOwnDeviceList(adding: (id: UInt8, name: String)? = nil, removing: Set<UInt8> = [], preSigned: SignedDeviceList? = nil) -> Bool {
        guard myDeviceID == 1, let session, let own = myIdentityPublicCached else { return false }
        let current = devices.lists[own]?.list ?? DeviceList.primaryOnly(counter: 0, addedAt: UInt64(Date().timeIntervalSince1970))
        var entries = current.devices.filter { !removing.contains($0.id) || $0.id == 1 }
        if let adding {
            guard !entries.contains(where: { $0.id == adding.id }), entries.count < DeviceList.maxDevices else { return false }
            entries.append(.init(id: adding.id, addedAt: UInt64(Date().timeIntervalSince1970)))
        }
        let list = DeviceList(counter: current.counter + 1, devices: entries.sorted { $0.id < $1.id })
        let signedFresh = preSigned ?? (try? SignedDeviceList.sign(list, with: session))
        // A list signed earlier (the one the new device already holds) is published
        // byte for byte, but only if it is still the next one and names what we add.
        if let preSigned {
            guard preSigned.list.counter == list.counter,
                  Set(preSigned.list.deviceIDs) == Set(list.deviceIDs) else { return false }
        }
        guard let signed = signedFresh, signed.verify(identity: own) else { return false }
        let oldIDs = Set(devices.devices(of: own))
        guard Storage.saveDeviceList(signed, for: own) else { return false }
        devices.lists[own] = signed
        var rows = devices.ownDevices
        if rows.isEmpty { rows = [.init(id: 1, name: Self.defaultPrimaryName, addedAt: Date(timeIntervalSince1970: TimeInterval(current.devices.first?.addedAt ?? 0)), isLocal: true)] }
        rows.removeAll { !Set(list.deviceIDs).contains($0.id) }
        if let adding { rows.append(.init(id: adding.id, name: adding.name, addedAt: Date(), isLocal: false)) }
        devices.ownDevices = rows.sorted { $0.id < $1.id }
        Storage.saveOwnDevices(devices.ownDevices)
        applyDeviceGates()
        for idx in state.contacts.indices where !isIdentityBlocked(state.contacts[idx].identityPub) {
            sendDeviceList(signed, toContactAt: idx)
        }
        var plain = Data([RelayClient.InnerEnvelopeKind.deviceList.rawValue])
        plain.append(signed.encode())
        for d in oldIDs.union(list.deviceIDs).subtracting([1]) {
            sendToSibling(device: d, plaintext: plain, messageId: Self.makeMessageId(), ttl: 7 * 86_400)
        }
        for d in removing where d != 1 {
            let key = DeviceDirectory.Key(identity: own, device: d)
            // Keep the session long enough for the notice above to be encrypted,
            // then drop it: nothing is sent to the removed device afterwards.
            devices.channels[key] = nil
            deviceBundleRequestedAt[key] = nil
        }
        let text = String(localized: "Your linked devices changed.", comment: "System line shown inside every chat when the list of devices linked to your own account changed")
        for i in state.contacts.indices { appendSystem(text, to: i) }
        persistSession()
        reconnectIfProtocolChanged()
        return true
    }

    static var defaultPrimaryName: String {
        String(localized: "This device", comment: "Name of the primary device in the list of linked devices")
    }

    @MainActor
    func removeLinkedDevice(_ id: UInt8) {
        guard id != 1 else { return }
        publishOwnDeviceList(removing: [id])
    }

    @MainActor
    func removeAllOtherDevices() {
        guard let own = myIdentityPublicCached else { return }
        let others = Set(devices.devices(of: own)).subtracting([1])
        guard !others.isEmpty else { return }
        publishOwnDeviceList(removing: others)
    }

    // MARK: - Receiving what a sibling sent

    /// Dispatch for an envelope whose verified sender is OUR OWN identity.
    @MainActor
    func handleSiblingEnvelope(_ received: Session.SealedReceived, kind: RelayClient.InnerEnvelopeKind, payload: Data) {
        guard let own = myIdentityPublicCached else { return }
        switch kind {
        case .deviceList:
            handleDeviceListEnvelope(payload: payload, from: received)
        case .sentTranscript:
            guard DeviceReceiveRules.isOwnSibling(sender: received.peer, senderDevice: received.device, ownIdentity: own, ownDevice: myDeviceID, ownDevices: devices.devices(of: own)) else { return }
            handleSentTranscript(payload)
        case .readSync:
            guard DeviceReceiveRules.isOwnSibling(sender: received.peer, senderDevice: received.device, ownIdentity: own, ownDevice: myDeviceID, ownDevices: devices.devices(of: own)) else { return }
            handleReadSync(payload)
        case .chainSeedDelivery:
            installDeviceChain(payload: payload, peer: own, device: received.device)
        default:
            // Nothing else is meaningful between two devices of one account.
            diagLog("devices", "ignored kind \(kind) from a sibling device")
        }
    }

    @MainActor
    func handleSentTranscript(_ payload: Data) {
        guard let t = SentTranscript.decode(payload),
              DeviceReceiveRules.isPlausible(sentAtMillis: t.sentAtMillis, now: Date()),
              case .peer(let identity)? = t.scope,
              let idx = contactIndex(forIdentity: identity) else { return }
        // Already shown (a duplicate, or the same message from two relays).
        guard !state.contacts[idx].log.contains(where: { $0.side == .me && $0.messageId == t.messageId }) else { return }
        let body = Data(t.inner.dropFirst())
        let when = Date(timeIntervalSince1970: TimeInterval(t.sentAtMillis) / 1000)
        var row: PersistedMessage
        switch t.innerKind {
        case RelayClient.InnerEnvelopeKind.chat.rawValue:
            row = PersistedMessage(side: .me, text: String(data: body, encoding: .utf8) ?? "", kind: .whisper, bytes: t.inner.count, timestamp: when, messageId: t.messageId)
        case RelayClient.InnerEnvelopeKind.reply.rawValue:
            guard body.count > 16 else { return }
            row = PersistedMessage(side: .me, text: String(data: body.dropFirst(16), encoding: .utf8) ?? "", kind: .whisper, bytes: t.inner.count, timestamp: when, messageId: t.messageId, replyTo: Data(body.prefix(16)))
        default:
            return
        }
        // A copy of something this account sent: it counts as delivered to the
        // account, not as a pending message of this device.
        state.contacts[idx].log.append(row)
        state.contacts[idx].log.sort { $0.timestamp < $1.timestamp }
        state.contacts[idx].lastMessageAt = max(state.contacts[idx].lastMessageAt ?? when, when)
        persistContactSliceAndAppended(row, at: idx)
    }

    @MainActor
    func handleReadSync(_ payload: Data) {
        guard let s = ReadSync.decode(payload), s.scope.count == 33,
              let idx = contactIndex(forIdentity: s.scope) else { return }
        let at = min(Date(timeIntervalSince1970: TimeInterval(s.readAtMillis) / 1000), Date())
        if (state.contacts[idx].lastSeenAt ?? .distantPast) < at {
            state.contacts[idx].lastSeenAt = at
            Storage.upsertContact(state.contacts[idx])
            refreshAppBadge()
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
        if myDeviceID != 1 { return 4 }   // a linked device has no version 3 form
        let mode = RelayWireDecision.nextMode(needsV4: needsRelayProtocolV4, knowledge: relayWire[host] ?? .init(), now: Date())
        return mode == .v4 ? 4 : 3
    }
}
