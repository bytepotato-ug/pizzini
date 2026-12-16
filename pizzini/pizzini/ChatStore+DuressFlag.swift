import Foundation

extension ChatStore {
    /// Record in the database whether a duress passcode is set. The
    /// Keychain rows cannot answer that (both codes always have a row), so
    /// the settings screen reads `state.duressPasscodeConfigured`.
    func setDuressPasscodeConfigured(_ configured: Bool) {
        guard state.duressPasscodeConfigured != configured else { return }
        state.duressPasscodeConfigured = configured
        Storage.upsertSettings(state)
    }

    /// Take over a duress passcode that the Keychain rename moved from an
    /// earlier build: the old named row was the only record of it, so the
    /// flag is set from it once the database is open. Safe to call again.
    func adoptMigratedDuressFlag() {
        AppPasscode.migrateIfNeeded()
        if AppPasscode.takeMigratedDuressFlag() {
            setDuressPasscodeConfigured(true)
        }
    }
}
