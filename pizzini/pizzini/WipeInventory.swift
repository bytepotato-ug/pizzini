import Foundation
import PizziniTor

/// Files outside the database and the Keychain that a duress wipe must take
/// with it, so the container of a wiped device looks like a fresh install.
/// Kept in one place: a new leftover belongs here, not in a scattered call.
@MainActor
enum WipeInventory {
    /// Stops the embedded Tor client, deletes its on-disk state and the cached
    /// transparency log. Both steps always run; the result is true only when
    /// both are confirmed.
    static func eraseNetworkState() -> Bool {
        eraseNetworkState(
            tor: { TorController.shared.eraseOnDiskStateForWipe() },
            transparencyCache: { TransparencyLog.eraseCache() },
        )
    }

    /// Test seam: the two erasers are injected, the combination is the logic.
    static func eraseNetworkState(tor: () -> Bool, transparencyCache: () -> Bool) -> Bool {
        let torErased = tor()
        let cacheErased = transparencyCache()
        return torErased && cacheErased
    }
}
