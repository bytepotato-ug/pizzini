import Foundation
import PizziniCryptoCore
#if os(iOS)
import UIKit
#endif

/// Moves the Keychain rows that only the foreground app reads from
/// `AfterFirstUnlock` to `WhenUnlocked` (iOS only).
///
/// Rows written by earlier builds carry the old class; `Keychain.write` sets
/// the class on every update, so rewriting a row with unchanged content is
/// the whole migration. It runs only while the app is active and the phone
/// is unlocked: a row that cannot be read right now is left alone and tried
/// again at the next activation, and nothing is ever deleted. Rows written
/// by this build already carry the new class and are skipped. The database
/// key chain and the rollback counter stay as they are, because the
/// background refresh needs them while the phone is locked.
@MainActor
enum KeychainAccessibilityMigration {
    /// The rows with no background reader: both passcode slots, the attempt
    /// counter, the backup set key and the transfer resume material.
    static var accounts: [String] {
        [
            AppPasscode.realSlotAccount,
            AppPasscode.duressSlotAccount,
            PasscodeLockoutStore.account,
            BackupKeyStore.account,
            TransferResumeStore.account,
        ]
    }

    struct Outcome: Equatable {
        var rewritten: [String] = []
        /// Rows that could not be read or rewritten now; the next run retries.
        var deferred: [String] = []
    }

    @discardableResult
    static func run(
        target: Keychain.Accessibility = .foregroundOnly,
        accounts: [String]? = nil,
        lookup: (String) -> KeychainLookup = { Keychain.lookup(account: $0) },
        accessibility: (String) -> Keychain.Accessibility? = { Keychain.accessibility(account: $0) },
        write: (Data, String, Keychain.Accessibility) -> Bool = { Keychain.write($0, account: $1, accessibility: $2) },
    ) -> Outcome {
        var outcome = Outcome()
        // The Mac keeps one class for every row.
        guard target != .afterFirstUnlock else { return outcome }
        for account in accounts ?? Self.accounts {
            switch lookup(account) {
            case .notFound:
                continue
            case .unavailable:
                outcome.deferred.append(account)
            case .found(let data):
                if accessibility(account) == target { continue }
                // Re-read right before writing so a concurrent save is never overwritten.
                guard lookup(account) == .found(data) else { outcome.deferred.append(account); continue }
                if write(data, account, target) {
                    outcome.rewritten.append(account)
                } else {
                    outcome.deferred.append(account)
                }
            }
        }
        return outcome
    }

    /// The app hook: only with the app active on an unlocked phone.
    static func runIfForeground() {
        #if os(iOS)
        guard UIApplication.shared.applicationState == .active,
              UIApplication.shared.isProtectedDataAvailable else { return }
        run()
        // The set key row may have been unreadable at launch; read it again now.
        BackupManager.shared.reload()
        #endif
    }
}
