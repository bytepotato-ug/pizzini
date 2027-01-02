import Foundation

extension HashChainToken {
    /// Serial queue for verifying a contact's seed delivery. Checking the
    /// root costs up to `maxChainLength` hashes, which must never run on
    /// the main actor, and a single serial queue keeps the results in
    /// arrival order.
    static let chainVerifyQueue = DispatchQueue(
        label: "pizzini.chain-verify",
        qos: .utility
    )

    /// Decode and verify a seed delivery on `chainVerifyQueue`, then hand
    /// the result to `install` on the main actor. Deliveries that arrive
    /// close together are installed in the order they arrived, so the
    /// last one wins exactly as with a synchronous install. `install`
    /// receives nil for a malformed or unverifiable delivery.
    @MainActor
    static func decodeSeedDeliveryOffMain(
        _ wire: Data,
        install: @escaping @MainActor (Chain?) -> Void
    ) {
        chainVerifyQueue.async {
            let chain = decodeSeedDelivery(wire)
            DispatchQueue.main.async {
                MainActor.assumeIsolated { install(chain) }
            }
        }
    }
}
