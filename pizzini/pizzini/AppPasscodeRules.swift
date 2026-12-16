import Foundation

/// Rules for choosing an app or duress passcode, and the settings-side
/// change flow. The rules apply when a code is set, never at unlock, so a
/// code chosen before they existed keeps working.
extension AppPasscode {
    /// Codes that are not a sequence, a repeat or a single character but are
    /// still among the first an attacker tries. Kept short on purpose: the
    /// pattern rules in `isWeak` carry most of the weight.
    private nonisolated static let commonCodes: Set<String> = [
        "112233", "123321", "696969", "159753", "147258", "147258369",
        "qwerty", "qwertz", "qwerty123", "password", "passcode", "pizzini",
        "letmein", "iloveyou", "abc123",
    ]

    /// True when `code` is trivially guessable: one repeated character, a
    /// run that steps by one (up or down), a block of one to three
    /// characters repeated, or one of `commonCodes`. ASCII letters are
    /// compared case-insensitively. The Kotlin app applies the same rule.
    nonisolated static func isWeak(_ code: String) -> Bool {
        let folded = code.unicodeScalars.map { scalar -> UInt32 in
            (65...90).contains(scalar.value) ? scalar.value + 32 : scalar.value
        }
        guard let first = folded.first else { return false }
        if folded.allSatisfy({ $0 == first }) { return true }
        if folded.count >= 2 {
            let step = Int64(folded[1]) - Int64(folded[0])
            if step == 1 || step == -1 {
                var run = true
                for i in 1..<folded.count where Int64(folded[i]) - Int64(folded[i - 1]) != step {
                    run = false
                    break
                }
                if run { return true }
            }
        }
        for unit in 1...3 where folded.count % unit == 0 && folded.count / unit >= 2 {
            if (0..<folded.count).allSatisfy({ folded[$0] == folded[$0 % unit] }) { return true }
        }
        var text = String.UnicodeScalarView()
        for value in folded { if let scalar = Unicode.Scalar(value) { text.append(scalar) } }
        return commonCodes.contains(String(text))
    }

    /// The checks every new code passes before anything is derived or
    /// counted: not empty, long enough, not weak.
    static func validateNewCode(_ passcode: String) throws {
        guard !passcode.isEmpty else { throw PasscodeError.empty }
        guard passcode.count >= minLength else {
            throw PasscodeError.tooShort(minimum: minLength)
        }
        guard !isWeak(passcode) else { throw PasscodeError.tooWeak }
    }

    /// Proves the user knows the current app passcode, in the counter the
    /// lock screen uses. The duress passcode counts as wrong and wipes
    /// nothing here.
    static func requireCurrent(
        _ current: String,
        verify: @MainActor (String) -> LockManager.SettingsVerification
    ) throws {
        switch verify(current) {
        case .ok: return
        case .wrong: throw PasscodeError.realPasscodeIncorrect
        case .blocked(let retryAt): throw PasscodeError.blocked(retryAt: retryAt)
        case .unavailable: throw PasscodeError.unavailable
        }
    }

    /// Set or change the app passcode from the settings. When a code is
    /// already set, `current` must verify (counted in the shared budget);
    /// the new value must pass the rules and must differ from the duress
    /// passcode. Nothing is written on any failure.
    static func setPasscode(
        _ passcode: String,
        current: String?,
        verify: @MainActor (String) -> LockManager.SettingsVerification = { LockManager.shared.verifyForSettings($0) }
    ) throws {
        try validateNewCode(passcode)
        switch passcodeGate() {
        case .unknown:
            throw PasscodeError.unavailable
        case .set:
            guard let current else { throw PasscodeError.realPasscodeIncorrect }
            try requireCurrent(current, verify: verify)
        case .none:
            break
        }
        try setPasscode(passcode)
    }
}
