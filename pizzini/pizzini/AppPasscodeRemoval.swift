import Foundation

/// Removing the app passcode or the duress passcode from the settings. Both
/// weaken the protection of the account, so both prove the current app
/// passcode first, in the counter the lock screen uses.
extension AppPasscode {
    /// Removes the app passcode (and with it the duress passcode). With a
    /// passcode set, `current` must verify; nothing is touched on a failure.
    static func removePasscode(
        current: String?,
        verify: @MainActor (String) -> LockManager.SettingsVerification = { LockManager.shared.verifyForSettings($0) }
    ) throws {
        try requireCurrentIfSet(current, verify: verify)
        clearPasscode()
    }

    /// Removes only the duress passcode, under the same proof.
    static func removeDuressPasscode(
        current: String?,
        verify: @MainActor (String) -> LockManager.SettingsVerification = { LockManager.shared.verifyForSettings($0) }
    ) throws {
        try requireCurrentIfSet(current, verify: verify)
        clearDuressPasscode()
    }

    private static func requireCurrentIfSet(
        _ current: String?,
        verify: @MainActor (String) -> LockManager.SettingsVerification
    ) throws {
        switch passcodeGate() {
        case .unknown:
            throw PasscodeError.unavailable
        case .set:
            guard let current else { throw PasscodeError.realPasscodeIncorrect }
            try requireCurrent(current, verify: verify)
        case .none:
            break
        }
    }
}
