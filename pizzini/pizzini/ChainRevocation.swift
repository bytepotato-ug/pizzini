import Foundation
import PizziniCryptoCore
import PizziniDB

/// Withdrawing the delivery-token chains this device issued to a contact (or to one device of it). A relay keeps a chain
/// valid until it is used up or idle for 90 days and knows nothing about blocks, so a blocked or removed contact would
/// otherwise keep waking the device and filling its queue with tokens it was given earlier.
enum ChainRevocation {
    /// Marks every register row of `owner` (all devices, all states; only `device` when given) as revoked and sends
    /// DEREGISTER_CHAIN `remove` for each row that changed, to every connected relay. A relay that is not connected now
    /// is served on its next connection, when the register replays revoked rows (`ChainReannouncer`). Rows that were
    /// revoked before are not sent again here and keep their time, so their 90 days do not restart.
    ///
    /// The register is its own table, so this works after the contact row is gone. Without a database there is no
    /// register and nothing to withdraw. A database that refuses the update is logged: the contact stays blocked locally
    /// and the chains time out at the relay as before.
    @discardableResult
    static func revoke(
        owner: Data,
        device: UInt8? = nil,
        storage: SQLiteStorage?,
        relays: ChainIssuanceRelays,
        now: Date = Date(),
    ) -> [IssuedChain] {
        guard let storage else { return [] }
        do {
            let change = try storage.revokeIssuedChains(
                owner: owner, device: device, now: IssuedChainRules.milliseconds(now),
            )
            for row in change.revoked { relays.deregister(row.baseChainID, .remove) }
            return change.revoked
        } catch {
            pzLog("[pizzini] chains of a blocked or removed contact could not be revoked: \(error)")
            return []
        }
    }
}

extension ChatStore {
    /// Revoke the chains issued to `identity` (one device, or all) at every connected relay. Never touches our own
    /// identity as a whole: the chains given to our own other devices are revoked per removed device only.
    func revokeIssuedChains(of identity: Data, device: UInt8? = nil) {
        if device == nil, identity == myIdentityPublicCached { return }
        ChainRevocation.revoke(
            owner: identity, device: device, storage: SQLiteStorage.shared, relays: chainIssuanceRelays(),
        )
    }
}
