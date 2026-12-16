import Foundation
import PizziniCryptoCore
import Security
import Testing
@testable import pizzini

/// Which accessibility class each Keychain row gets. Rows that only the foreground app reads must not be handed out
/// while the phone is locked (iOS); the rows the background refresh needs stay readable after the first unlock.
@MainActor
@Suite("Keychain accessibility classes", .serialized, .enabled(if: KeychainTestSupport.usable, KeychainTestSupport.skipReason))
struct KeychainAccessibilityTests {
    private let probe = "pizzini.test.accessibility-probe"

    @Test func foregroundOnlyIsWhenUnlockedOnIOSAndUnchangedOnMac() {
        #if os(iOS)
        #expect(Keychain.Accessibility.foregroundOnly == .whenUnlocked)
        #else
        #expect(Keychain.Accessibility.foregroundOnly == .afterFirstUnlock)
        #endif
    }

    @Test func writeDefaultsToAfterFirstUnlockAndHonoursTheParameter() {
        defer { Keychain.delete(account: probe) }
        #expect(Keychain.write(Data([1]), account: probe))
        #expect(Keychain.accessibility(account: probe) == .afterFirstUnlock)
        // An update changes the class of an existing row, which is what the migration relies on.
        #expect(Keychain.write(Data([1]), account: probe, accessibility: .whenUnlocked))
        #expect(Keychain.accessibility(account: probe) == .whenUnlocked)
        #expect(Keychain.lookup(account: probe) == .found(Data([1])))
        #expect(Keychain.write(Data([2]), account: probe, accessibility: .afterFirstUnlock))
        #expect(Keychain.accessibility(account: probe) == .afterFirstUnlock)
    }

    @Test func passcodeSlotsCarryTheForegroundClass() throws {
        AppPasscode.eraseAll()
        defer { AppPasscode.eraseAll() }
        try AppPasscode.setPasscode("correct horse battery")
        try AppPasscode.setDuressPasscode("duressDuress")
        #expect(Keychain.accessibility(account: AppPasscode.realSlotAccount) == .foregroundOnly)
        #expect(Keychain.accessibility(account: AppPasscode.duressSlotAccount) == .foregroundOnly)
    }

    @Test func counterBackupKeyAndResumeMaterialCarryTheForegroundClass() {
        defer {
            PasscodeLockoutStore.reset()
            BackupKeyStore.erase()
            TransferResumeStore.erase()
        }
        #expect(PasscodeLockoutStore.save(LockoutState(attempts: 2, lastFailedAt: Date())))
        #expect(Keychain.accessibility(account: PasscodeLockoutStore.account) == .foregroundOnly)

        let material = BackupKeyStore.Material(
            params: Argon2id.Params(memoryKiB: 8, timeIterations: 1, parallelism: 1),
            setSalt: Data(repeating: 1, count: 32),
            setKey: Data(repeating: 2, count: 32),
        )
        #expect(BackupKeyStore.save(material))
        #expect(Keychain.accessibility(account: BackupKeyStore.account) == .foregroundOnly)

        let (payload, _) = TransferQRPayload.make()
        #expect(TransferResumeStore.save(payload: payload, snapshotHash: Data(repeating: 3, count: 32)))
        #expect(Keychain.accessibility(account: TransferResumeStore.account) == .foregroundOnly)
    }

    @Test func rollbackCounterStaysReadableAfterFirstUnlock() {
        defer { KeychainRollbackCounter.erase() }
        #expect(KeychainRollbackCounter().store(7))
        #expect(Keychain.accessibility(account: KeychainRollbackCounter.account) == .afterFirstUnlock)
    }
}
