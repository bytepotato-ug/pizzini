import Foundation

// Delayed work that belongs to one identity (the staggered legs of a group
// send, the decoy answer, the walk over the contacts after an import) must
// not outlive that identity. A duress wipe or an identity reset replaces the
// keys and the contact list in place; a leg that wakes up afterwards would
// otherwise run against the new identity's connections with the old
// identity's ciphertext.
//
// Two guards, both needed: the tasks are cancelled so they stop sleeping, and
// each one re-reads `identityGeneration` after its sleep, because a
// cancellation only takes effect at the next suspension point and `try?`
// around `Task.sleep` swallows it.
extension ChatStore {
    /// Ends all pending identity-bound work. Call it first in every path that
    /// replaces or erases the identity.
    func invalidateIdentityBoundWork() {
        identityGeneration &+= 1
        for task in identityBoundTasks.values {
            task.cancel()
        }
        identityBoundTasks.removeAll()
        // The post-import walk is one of the cancelled tasks and must not
        // leave its flag set: a new import after a reset would never start.
        postImportRunning = false
    }

    /// Runs `body` on the main actor and keeps the task in the pending set
    /// until it ends, so `invalidateIdentityBoundWork()` can cancel it.
    /// The body checks `identityGeneration` itself where it sleeps.
    @discardableResult
    func launchIdentityBound(_ body: @escaping @MainActor () async -> Void) -> UUID {
        let key = UUID()
        let task = Task { @MainActor [weak self] in
            await body()
            self?.identityBoundTasks[key] = nil
        }
        identityBoundTasks[key] = task
        return key
    }

    /// Runs `work` after `seconds`, unless the identity was replaced or
    /// erased in between. `work` gets the store so it does not capture it.
    @discardableResult
    func runIdentityBound(
        afterSeconds seconds: TimeInterval,
        _ work: @escaping @MainActor (ChatStore) -> Void,
    ) -> UUID {
        let generation = identityGeneration
        return launchIdentityBound { [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(max(0, seconds) * 1_000_000_000))
            guard let self, self.identityGeneration == generation, !Task.isCancelled else { return }
            work(self)
        }
    }
}
