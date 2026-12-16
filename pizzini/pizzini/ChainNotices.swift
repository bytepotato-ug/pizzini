import Foundation
import PizziniCryptoCore

/// What a relay says about a chain (CHAIN_NOTICE): the chain it names is not valid for us there. A single relay can say
/// so without being right (it lost its state, or it lies), so a notice only starts the normal recovery, and only for the
/// chain we send with now. The chain stays stored and in use until the contact's new seed replaces it.
extension ChatStore {
    /// Whose current outbound chain has this relay-scoped id at the relay with `namespace`, if anybody's.
    @MainActor
    func outboundChainOwner(scopedChainID: Data, namespace: Data) -> (identity: Data, device: UInt8)? {
        guard scopedChainID.count == HashChainToken.chainIDSize, !namespace.isEmpty else { return nil }
        func matches(_ chain: HashChainToken.Chain?) -> Bool {
            guard let chain else { return false }
            return HashChainToken.relayScopedChainID(baseChainID: chain.chainID, relayNamespace: namespace) == scopedChainID
        }
        for contact in state.contacts where matches(contact.outboundTokenChain) {
            return (contact.identityPub, 1)
        }
        for (key, channel) in devices.channels where matches(channel.outboundChain) {
            return (key.identity, key.device)
        }
        return nil
    }

    /// React to CHAIN_NOTICE `reason` for `scopedChainID` (the id as the relay with `namespace` knows it).
    /// Reasons 1 (unknown chain) and 3 (bad value) for the chain we use now ask the contact for a new one, through the
    /// same request as an exhausted chain (one per hour and contact device). Everything else is a log line: a notice
    /// for an older chain (the successor is already in use), a stale token or a throttle (the relay is fine, the token
    /// is just not accepted right now), or a refused registration (the next connection registers again).
    /// `request` replaces the BUNDLE_REQUEST in tests. Returns whether a request was started.
    @MainActor
    @discardableResult
    func handleChainNotice(
        reason: UInt8,
        scopedChainID: Data,
        namespace: Data,
        now: Date = Date(),
        request: ((_ identity: Data, _ device: UInt8) -> Void)? = nil,
    ) -> Bool {
        let name = reason == RelayWire.ChainNoticeReason.unknownChain ? "unknown chain"
            : reason == RelayWire.ChainNoticeReason.badValue ? "bad value" : "reason \(reason)"
        guard reason == RelayWire.ChainNoticeReason.unknownChain || reason == RelayWire.ChainNoticeReason.badValue else {
            diagLog("chain", "relay notice (\(name)) for chain \(hex(scopedChainID))")
            return false
        }
        guard let owner = outboundChainOwner(scopedChainID: scopedChainID, namespace: namespace) else {
            diagLog("chain", "relay notice (\(name)) for a chain that is not in use, ignored")
            return false
        }
        if owner.device == 1, let idx = contactIndex(forIdentity: owner.identity) {
            diagLog("chain", "relay notice (\(name)) for the chain of \(short(owner.identity))")
            return recoverChainAfterExhaustion(forContactAt: idx, request: request.map { r in { r($0, 1) } })
        }
        let key = DeviceDirectory.Key(identity: owner.identity, device: owner.device)
        if let last = deviceChainRecoveryRequestedAt[key], now.timeIntervalSince(last) < Self.chainNoticeRecoveryCooldown {
            return false
        }
        deviceChainRecoveryRequestedAt[key] = now
        diagLog("chain", "relay notice (\(name)) for the chain of \(short(owner.identity)) device \(owner.device)")
        if let request { request(owner.identity, owner.device) } else {
            requestBundleWithHashcash(fromPeer: owner.identity, device: owner.device)
        }
        return true
    }

    /// Same spacing as `recoverChainAfterExhaustion` keeps for device 1.
    static let chainNoticeRecoveryCooldown: TimeInterval = 60 * 60
}
