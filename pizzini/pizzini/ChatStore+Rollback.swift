import Foundation

// Fail safe after a detected rollback of the local state (RollbackGuard.swift, storage-core/src/rollback.rs). The database is
// older than what this device itself committed, so the ratchet state in it may be one the peers have already moved past: encrypting
// with it would use message keys again, and old delivery token indexes, a removed device and a block would be back. A restored backup
// has the same problem and the same cure (PROTOCOL 11.8 "Restored state is never used", 21.4): the backup import records the same
// task in its own transaction, and both run this, step by step:
// every session is dropped, the primary waits for the newest own device list, and a session refresh towards every contact runs
// as soon as a relay is up (the post import task "restore"). Nothing connects before that.
extension ChatStore {
    /// Run the recovery when the database recorded that it is owed. Called from `init`, after the session is loaded and before the
    /// device gates and the relay connection. Returns false when the sessions could not be dropped: the caller sets `initError` and
    /// must not connect (fail closed).
    @MainActor
    func recoverFromRollbackIfOwed() -> Bool {
        guard Storage.rollbackRecoveryPending else { return true }
        let plan = PostImportRules.plan(for: .backup)
        guard invalidateRestoredSessions() else { return false }
        // A restored primary holds an old copy of its device list: it waits for the newest one from the devices linked after it.
        if plan.waitForOwnList { beginRestoreWait() }
        UserDefaults.standard.set("restore", forKey: Self.postImportTaskDefaultsKey)
        // Only now is the work recorded somewhere else (the sessions are dropped and persisted, the refresh is queued).
        Storage.markRollbackRecoveryDone()
        rollbackNoticePending = Storage.rollbackNoticePending
        return true
    }

    /// The user has seen the notice.
    @MainActor
    func dismissRollbackNotice() {
        rollbackNoticePending = false
        Storage.markRollbackNoticeSeen()
    }
}
