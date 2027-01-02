import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// Rows written by earlier builds carry `AfterFirstUnlock`; the migration rewrites those that only the foreground app
/// reads, with the same content, and never deletes anything.
@MainActor
@Suite("Keychain accessibility migration", .serialized)
struct AccessibilityMigrationTests {
    @Test("old rows are rewritten once with their content unchanged, absent rows stay absent", .enabled(if: KeychainTestSupport.usable, KeychainTestSupport.skipReason))
    func realKeychain() {
        let old = "pizzini.test.migration-old"
        let fresh = "pizzini.test.migration-new"
        let absent = "pizzini.test.migration-absent"
        defer { for a in [old, fresh, absent] { Keychain.delete(account: a) } }
        let content = Data((0..<40).map { UInt8($0) })
        #expect(Keychain.write(content, account: old))
        #expect(Keychain.write(Data([9]), account: fresh, accessibility: .whenUnlocked))
        #expect(Keychain.accessibility(account: old) == .afterFirstUnlock)

        let first = KeychainAccessibilityMigration.run(target: .whenUnlocked, accounts: [old, fresh, absent])
        #expect(first.rewritten == [old])
        #expect(first.deferred.isEmpty)
        #expect(Keychain.accessibility(account: old) == .whenUnlocked)
        #expect(Keychain.lookup(account: old) == .found(content))
        #expect(Keychain.lookup(account: fresh) == .found(Data([9])))
        #expect(Keychain.lookup(account: absent) == .notFound)

        let second = KeychainAccessibilityMigration.run(target: .whenUnlocked, accounts: [old, fresh, absent])
        #expect(second == KeychainAccessibilityMigration.Outcome())
    }

    @Test("a row that cannot be read or rewritten now is deferred and nothing is deleted")
    func deferredWhenLocked() {
        var writes: [String] = []
        let outcome = KeychainAccessibilityMigration.run(
            target: .whenUnlocked,
            accounts: ["a", "b", "c"],
            lookup: { account in
                switch account {
                case "a": return .unavailable(-25308)
                case "b": return .found(Data([1]))
                default: return .found(Data([2]))
                }
            },
            accessibility: { _ in .afterFirstUnlock },
            write: { _, account, _ in
                writes.append(account)
                return account == "c"
            },
        )
        #expect(outcome.rewritten == ["c"])
        #expect(outcome.deferred == ["a", "b"])
        #expect(writes == ["b", "c"], "an unreadable row is not written")
    }

    @Test("the Mac keeps one class: the migration does nothing there")
    func targetAfterFirstUnlockIsANoOp() {
        var touched = false
        let outcome = KeychainAccessibilityMigration.run(
            target: .afterFirstUnlock,
            accounts: ["a"],
            lookup: { _ in touched = true; return .found(Data([1])) },
            accessibility: { _ in nil },
            write: { _, _, _ in touched = true; return true },
        )
        #expect(!touched)
        #expect(outcome == KeychainAccessibilityMigration.Outcome())
    }

    @Test("the migrated rows are exactly the ones without a background reader")
    func accountList() {
        #expect(Set(KeychainAccessibilityMigration.accounts) == [
            AppPasscode.realSlotAccount, AppPasscode.duressSlotAccount, PasscodeLockoutStore.account,
            BackupKeyStore.account, TransferResumeStore.account,
        ])
        #expect(!KeychainAccessibilityMigration.accounts.contains(KeychainRollbackCounter.account))
        #expect(!KeychainAccessibilityMigration.accounts.contains(where: { $0.hasPrefix("db-") }))
    }

    @Test("the backup set key counts as configured unless the row is absent", .enabled(if: KeychainTestSupport.usable, KeychainTestSupport.skipReason))
    func backupKeyConfiguredState() {
        let saved = BackupKeyStore.load()
        defer { if let saved { BackupKeyStore.save(saved) } else { BackupKeyStore.erase() } }
        BackupKeyStore.erase()
        #expect(!BackupKeyStore.isConfigured())
        let material = BackupKeyStore.Material(
            params: Argon2id.Params(memoryKiB: 8, timeIterations: 1, parallelism: 1),
            setSalt: Data(repeating: 1, count: 32), setKey: Data(repeating: 2, count: 32))
        #expect(BackupKeyStore.save(material))
        #expect(BackupKeyStore.isConfigured())
    }
}
