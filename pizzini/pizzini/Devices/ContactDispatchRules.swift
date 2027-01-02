import Foundation
import PizziniCryptoCore

/// Which handler an inner envelope of a contact reaches, decided by the kind and by the
/// device that sent it. The Rust core makes the same decision; both must agree, because
/// a device other than 1 must never touch the channel to the contact's primary device.
nonisolated enum ContactDispatchRules {
    enum Route: Equatable, Sendable {
        /// Replace the chain of the channel to the contact's primary device.
        case primaryChain
        /// Replace the chain of the channel to that one device.
        case deviceChain
        /// Record the renewed session of the primary device.
        case sessionRefresh
        /// Not acted on: only a diagnostic entry is written.
        case ignore
        /// Mint and ship a fresh chain to the primary device.
        case serveChain
        /// Reset and set up again the channel to that device.
        case resetChannel
    }

    /// Only the three kinds below depend on the sender's device; every other kind returns nil.
    static func route(kind: RelayClient.InnerEnvelopeKind, senderDevice: UInt8) -> Route? {
        let primary = senderDevice == 1
        switch kind {
        case .chainSeedDelivery: return primary ? .primaryChain : .deviceChain
        case .sessionRefresh: return primary ? .sessionRefresh : .ignore
        case .chainRefreshRequest: return primary ? .serveChain : .resetChannel
        default: return nil
        }
    }
}
