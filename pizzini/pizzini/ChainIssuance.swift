import Foundation
import PizziniCryptoCore
import PizziniDB

/// The frames an issuance sends to the connected relays. Behind closures so a test can record the exact order.
struct ChainIssuanceRelays {
    /// REGISTER_CHAIN for the chain, to every connected relay, with the id derived for that relay.
    var register: (HashChainToken.Chain) -> Void
    /// DEREGISTER_CHAIN for the chain with this base id, to every connected relay, with the id derived for that relay.
    var deregister: (_ baseChainID: Data, _ mode: RelayWire.DeregisterChainMode) -> Void
}

/// Issuing a delivery-token chain to one contact device: write the register row, register the chain at the relays,
/// hand over the seed and only then let the previous chain of that device go. A chain nobody holds is withdrawn again,
/// and the previous chain stays in force, so a failed issuance never leaves the contact without a working token.
enum ChainIssuance {
    /// `ship` sends the seed to the contact device and returns whether it went out (no session, a failed persist or no
    /// connected relay all mean `false`). Returns the same value.
    ///
    /// Without a database (`storage` nil: before start-up finished, or a test host) the register is skipped and only the
    /// frame order is kept. A database that refuses the row aborts the issuance before anything reaches a relay,
    /// because a chain the register does not know could never be replaced or withdrawn.
    @discardableResult
    static func issue(
        chain: HashChainToken.Chain,
        owner: Data,
        device: UInt8,
        storage: SQLiteStorage?,
        relays: ChainIssuanceRelays,
        now: Date = Date(),
        ship: () -> Bool,
    ) -> Bool {
        let nowMs = IssuedChainRules.milliseconds(now)
        if let storage {
            let row = IssuedChain(
                baseChainID: chain.chainID, ownerIdentity: owner, ownerDevice: device, root: chain.root,
                length: UInt32(clamping: chain.length), stepVersion: chain.version, state: .active,
                issuedAt: nowMs, changedAt: nowMs,
            )
            do { try storage.recordIssuedChain(row) } catch {
                pzLog("[pizzini] chain issuance aborted, register write failed: \(error)")
                return false
            }
        }
        relays.register(chain)
        guard ship() else {
            if let storage {
                do { try storage.deleteIssuedChain(baseChainID: chain.chainID) } catch {
                    pzLog("[pizzini] chain register row of an unsent chain could not be removed: \(error)")
                }
            }
            relays.deregister(chain.chainID, .remove)
            return false
        }
        guard let storage else { return true }
        do {
            let change = try storage.supersedeIssuedChains(owner: owner, device: device, keeping: chain.chainID, now: nowMs)
            for old in change.superseded { relays.deregister(old.baseChainID, .retire) }
            for old in change.revoked { relays.deregister(old.baseChainID, .remove) }
        } catch {
            // The new chain is in use; the old rows stay active and are registered again on every connection until
            // the next issuance supersedes them.
            pzLog("[pizzini] previous chains could not be marked superseded: \(error)")
        }
        return true
    }
}

extension ChatStore {
    /// The relay frames of an issuance through every ready relay.
    func chainIssuanceRelays() -> ChainIssuanceRelays {
        ChainIssuanceRelays(
            register: { [weak self] chain in
                self?.broadcastToRelays {
                    $0.sendRegisterChain(
                        chainID: HashChainToken.relayScopedChainID(
                            baseChainID: chain.chainID, relayNamespace: $0.deliveryTokenNamespace,
                        ),
                        root: chain.root, length: UInt32(chain.length), version: chain.version,
                    )
                }
            },
            deregister: { [weak self] baseChainID, mode in
                self?.broadcastToRelays {
                    $0.sendDeregisterChain(
                        chainID: HashChainToken.relayScopedChainID(
                            baseChainID: baseChainID, relayNamespace: $0.deliveryTokenNamespace,
                        ),
                        mode: mode,
                    )
                }
            },
        )
    }
}
