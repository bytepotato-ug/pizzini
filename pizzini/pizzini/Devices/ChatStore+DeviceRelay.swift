import Foundation
import PizziniCryptoCore

/// Version 4 callbacks of `RelayClientDelegate`: frames that name the sending
/// device. Device 1 of a contact keeps the unchanged handlers; everything else
/// (a device other than 1, or one of our own devices) goes to the device flows
/// in `ChatStore+Devices.swift`.
extension ChatStore {
    nonisolated func relayClient(_ client: RelayClient, didReceiveBundleRequestFrom fromPeer: Data, fromDevice: UInt8) {
        Task { @MainActor in
            if fromDevice == 1, fromPeer != self.myIdentityPublicCached {
                self.relayClient(client, didReceiveBundleRequestFrom: fromPeer)
            } else {
                self.handleDeviceBundleRequest(from: fromPeer, device: fromDevice)
            }
        }
    }

    nonisolated func relayClient(_ client: RelayClient, didReceiveBundleFrom fromPeer: Data, fromDevice: UInt8, bundle: Data) {
        Task { @MainActor in
            if fromDevice == 1, fromPeer != self.myIdentityPublicCached {
                self.relayClient(client, didReceiveBundleFrom: fromPeer, bundle: bundle)
            } else {
                self.handleDeviceBundle(from: fromPeer, device: fromDevice, bundle: bundle)
            }
        }
    }

    nonisolated func relayClient(_ client: RelayClient, helloV4EndedWithoutAnyFrame: Bool) {
        Task { @MainActor in
            guard let i = self.relays.firstIndex(where: { $0 === client }), i < self.relayDescriptors.count else { return }
            self.noteRelayProtocol(host: self.relayDescriptors[i].host, .v4ClosedBeforeAnyFrame)
        }
    }

    /// Called from the STATUS handler: the relay's answer tells which protocol
    /// version the connection really runs (docs/PROTOCOL.md 7.13.10).
    @MainActor
    func noteStatusProtocol(_ status: RelayStatus, client: RelayClient, host: String) {
        if client.wireVersion == 4, status.protocolVersion == 4 {
            noteRelayProtocol(host: host, .v4StatusAnswered)
        } else if client.wireVersion == 3, status.protocolVersion == 3 {
            noteRelayProtocol(host: host, .v3StatusAnswered)
        }
    }

    /// Read receipt copies for the contact's other devices (best effort: a
    /// device whose channel is not ready simply does not get one).
    @MainActor
    func sendBestEffortCompanions(forContactAt idx: Int, inner: Data, ttl: UInt32) {
        guard let session else { return }
        let identity = state.contacts[idx].identityPub
        for d in devices.devices(of: identity) where d != 1 && deviceChannelReady(identity, d) {
            guard let token = mintToken(forPeer: identity, device: d) else { continue }
            do {
                let sealed = try session.encryptSealed(peer: identity, device: d, messageId: Self.makeMessageId(), plaintext: inner)
                guard persistSession() else { rollbackToken(forPeer: identity, device: d, mintedIndex: token.index); continue }
                let n = sendSealedToRelays(toPeer: identity, toDevice: d, sealedCiphertext: sealed, ttlSeconds: ttl, baseToken: HashChainToken.encode(token))
                if n == 0 { rollbackToken(forPeer: identity, device: d, mintedIndex: token.index) }
            } catch {
                rollbackToken(forPeer: identity, device: d, mintedIndex: token.index)
            }
        }
    }

    /// A housekeeping message (group key, group operation, bootstrap) for the
    /// contact's other devices, sealed and sent now or from the backlog later.
    @MainActor
    func sendHousekeepingCompanions(forContactAt idx: Int, messageId: Data, inner: Data, ttl: UInt32) {
        let companions = sealCompanions(forContactAt: idx, messageId: messageId, inner: inner, ttl: ttl)
        sendCompanions(toPeer: state.contacts[idx].identityPub, companions: companions, ttl: ttl)
    }

    /// The same inner message for every other device of our own account (group
    /// traffic we send from this device, so that they stay in step).
    @MainActor
    func mirrorToSiblings(inner: Data) {
        guard let own = myIdentityPublicCached else { return }
        for d in devices.siblings(ownIdentity: own) {
            sendToSibling(device: d, plaintext: inner, messageId: Self.makeMessageId())
        }
    }
}
