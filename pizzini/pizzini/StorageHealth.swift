import Foundation
import Observation

/// Whether the database takes writes. A full disk or a damaged file makes a
/// write fail while the app keeps running on what it holds in memory, so the
/// failure has to be visible and what was not written has to be written again.
@MainActor
@Observable
final class StorageHealth {
    static let shared = StorageHealth()

    /// True from a failed write until the next one that succeeds.
    private(set) var failing = false

    /// Something in memory may be missing on disk. `ChatStore` writes the
    /// whole state again and then clears this.
    @ObservationIgnored var needsFullPersist = false

    func note(_ saved: Bool) {
        if !saved { needsFullPersist = true }
        if failing == saved { failing = !saved }
    }

    func reset() {
        failing = false
        needsFullPersist = false
    }
}
