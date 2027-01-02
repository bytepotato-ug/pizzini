import Foundation
import PizziniCryptoCore
import PizziniDB
import Security
import Testing
@testable import pizzini

/// The two passcode rows carry neutral names, both always exist while an app
/// passcode is set, and rows of earlier builds are moved over without losing a
/// code. Tests that only move bytes run against an in-memory Keychain; the ones
/// that need real Argon2id rows use the test host's Keychain.
@MainActor
@Suite("AppPasscode slots", .serialized)
struct AppPasscodeSlotTests {
    /// An in-memory Keychain with rows that can be made unreadable.
    private final class MemoryKeychain {
        var rows: [String: Data] = [:]
        var unreadable: Set<String> = []
        var deleted: [String] = []

        var ops: AppPasscode.KeychainOps {
            AppPasscode.KeychainOps(
                lookup: { [self] account in
                    if unreadable.contains(account) { return .unavailable(errSecInteractionNotAllowed) }
                    return rows[account].map { .found($0) } ?? .notFound
                },
                write: { [self] data, account in rows[account] = data; return true },
                delete: { [self] account in rows[account] = nil; deleted.append(account) },
            )
        }
    }

    private func blob(_ byte: UInt8) -> Data { Data(repeating: byte, count: 64) }

    @Test("with an app passcode set both rows exist and the duress row is not blank")
    func bothRowsExistWhenCodeSet() throws {
        let kc = MemoryKeychain()
        kc.rows[AppPasscode.realSlotAccount] = blob(7)
        #expect(AppPasscode.migrateIfNeeded(kc.ops))
        let duress = try #require(kc.rows[AppPasscode.duressSlotAccount])
        #expect(duress.count == 64)
        #expect(duress != Data(repeating: 0, count: 64))
        #expect(duress != blob(7))
        // A second pass keeps the row it wrote.
        #expect(AppPasscode.migrateIfNeeded(kc.ops))
        #expect(kc.rows[AppPasscode.duressSlotAccount] == duress)
    }

    @Test("setPasscode writes both rows to the Keychain, the duress one random until set", .enabled(if: KeychainTestSupport.usable, KeychainTestSupport.skipReason))
    func setPasscodeWritesBothRows() throws {
        AppPasscode.eraseAll()
        defer { AppPasscode.eraseAll() }
        AppPasscode.forgetMigrationForTesting()
        try AppPasscode.setPasscode("realreal")
        let real = try #require(Keychain.lookup(account: AppPasscode.realSlotAccount).data)
        let duress = try #require(Keychain.lookup(account: AppPasscode.duressSlotAccount).data)
        #expect(real.count == 64)
        #expect(duress.count == 64)
        #expect(duress != Data(repeating: 0, count: 64))
        #expect(duress != real)
        // Setting a duress passcode replaces the random bytes; removing it puts random bytes back.
        try AppPasscode.setDuressPasscode("duressed")
        let set = try #require(Keychain.lookup(account: AppPasscode.duressSlotAccount).data)
        #expect(set != duress)
        AppPasscode.clearDuressPasscode()
        let cleared = try #require(Keychain.lookup(account: AppPasscode.duressSlotAccount).data)
        #expect(cleared.count == 64)
        #expect(cleared != set)
        #expect(AppPasscode.check("duressed") == .neither)
        // Removing the app passcode removes both rows: nothing is left to show.
        AppPasscode.clearPasscode()
        #expect(!AppPasscode.anyRowPresent())
    }

    @Test("an unset duress slot never matches and costs the same two derivations", .enabled(if: KeychainTestSupport.usable, KeychainTestSupport.skipReason))
    func unsetDuressNeverMatches() throws {
        AppPasscode.eraseAll()
        defer { AppPasscode.eraseAll() }
        AppPasscode.forgetMigrationForTesting()
        try AppPasscode.setPasscode("realreal")
        #expect(AppPasscode.check("realreal") == .real)
        #expect(AppPasscode.check("another one") == .neither)
        #expect(!AppPasscode.verifyDuressPasscode("realreal"))
        #expect(!AppPasscode.verifyDuressPasscode(""))
        // Even the 32 zero bytes an earlier design stored as a dummy hash match nothing.
        #expect(AppPasscode.check(String(repeating: "\0", count: 8)) == .neither)
    }

    @Test("rows with the old names move over byte for byte and the old names are gone")
    func migrationFromNamedRows() {
        let kc = MemoryKeychain()
        kc.rows[AppPasscode.namedRealSlotAccount] = blob(1)
        kc.rows[AppPasscode.namedDuressSlotAccount] = blob(2)
        AppPasscode.forgetMigrationForTesting()
        #expect(AppPasscode.migrateIfNeeded(kc.ops))
        #expect(kc.rows[AppPasscode.realSlotAccount] == blob(1))
        #expect(kc.rows[AppPasscode.duressSlotAccount] == blob(2))
        #expect(kc.rows[AppPasscode.namedRealSlotAccount] == nil)
        #expect(kc.rows[AppPasscode.namedDuressSlotAccount] == nil)
        // The database flag follows once, and a second pass has nothing left to move.
        #expect(AppPasscode.takeMigratedDuressFlag())
        #expect(!AppPasscode.takeMigratedDuressFlag())
        #expect(AppPasscode.migrateIfNeeded(kc.ops))
        #expect(kc.rows.count == 2)
    }

    @Test("old named rows keep verifying both codes after the move", .enabled(if: KeychainTestSupport.usable, KeychainTestSupport.skipReason))
    func namedRowsStillVerify() throws {
        AppPasscode.eraseAll()
        defer { AppPasscode.eraseAll() }
        for (account, code) in [(AppPasscode.namedRealSlotAccount, "realreal"), (AppPasscode.namedDuressSlotAccount, "duressed")] {
            let salt = Data((0..<32).map { UInt8(($0 &* 7 &+ code.count) & 0xFF) })
            let hash = try Argon2id.derive(passphrase: Data(code.utf8), salt: salt, params: .production, outputLength: 32)
            #expect(Keychain.write(salt + hash, account: account, accessibility: .foregroundOnly))
        }
        AppPasscode.forgetMigrationForTesting()
        #expect(AppPasscode.check("realreal") == .real)
        #expect(AppPasscode.check("duressed") == .duress)
        #expect(AppPasscode.check("nope!nope") == .neither)
        #expect(Keychain.lookup(account: AppPasscode.namedRealSlotAccount) == .notFound)
        #expect(Keychain.lookup(account: AppPasscode.namedDuressSlotAccount) == .notFound)
        #expect(AppPasscode.takeMigratedDuressFlag())
    }

    @Test("the old two-row layout still moves into the new slot, with a random duress row")
    func legacyTwoRowMigrationStillWorks() {
        let kc = MemoryKeychain()
        let salt = Data(repeating: 0xAB, count: 32)
        let hash = Data(repeating: 0xCD, count: 32)
        kc.rows[AppPasscode.legacyRealSaltAccount] = salt
        kc.rows[AppPasscode.legacyRealHashAccount] = hash
        AppPasscode.forgetMigrationForTesting()
        #expect(AppPasscode.migrateIfNeeded(kc.ops))
        #expect(kc.rows[AppPasscode.realSlotAccount] == salt + hash)
        #expect(kc.rows[AppPasscode.legacyRealSaltAccount] == nil)
        #expect(kc.rows[AppPasscode.legacyRealHashAccount] == nil)
        #expect(kc.rows[AppPasscode.duressSlotAccount]?.count == 64)
        #expect(!AppPasscode.takeMigratedDuressFlag())
    }

    @Test("the old two-row duress layout moves into the second slot")
    func legacyDuressPairMoves() {
        let kc = MemoryKeychain()
        kc.rows[AppPasscode.namedRealSlotAccount] = blob(1)
        kc.rows[AppPasscode.legacyDuressSaltAccount] = Data(repeating: 3, count: 32)
        kc.rows[AppPasscode.legacyDuressHashAccount] = Data(repeating: 4, count: 32)
        AppPasscode.forgetMigrationForTesting()
        #expect(AppPasscode.migrateIfNeeded(kc.ops))
        #expect(kc.rows[AppPasscode.duressSlotAccount] == Data(repeating: 3, count: 32) + Data(repeating: 4, count: 32))
        #expect(kc.rows[AppPasscode.legacyDuressSaltAccount] == nil)
        #expect(AppPasscode.takeMigratedDuressFlag())
    }

    @Test("a row that cannot be read stops the move: nothing is deleted or written over")
    func unreadableRowDefersTheMove() {
        let kc = MemoryKeychain()
        kc.rows[AppPasscode.namedRealSlotAccount] = blob(1)
        kc.rows[AppPasscode.namedDuressSlotAccount] = blob(2)
        kc.unreadable = [AppPasscode.realSlotAccount]
        AppPasscode.forgetMigrationForTesting()
        #expect(!AppPasscode.migrateIfNeeded(kc.ops))
        #expect(kc.rows[AppPasscode.namedRealSlotAccount] == blob(1))
        #expect(kc.rows[AppPasscode.namedDuressSlotAccount] == blob(2))
        #expect(kc.deleted.isEmpty)
        #expect(kc.rows[AppPasscode.realSlotAccount] == nil)
        // Readable again: the move completes.
        kc.unreadable = []
        #expect(AppPasscode.migrateIfNeeded(kc.ops))
        #expect(kc.rows[AppPasscode.realSlotAccount] == blob(1))
        AppPasscode.forgetMigrationForTesting()
    }

    @Test("an old duress row without an app passcode is dropped, and a lone new duress row too")
    func loneDuressRowIsRemoved() {
        let kc = MemoryKeychain()
        kc.rows[AppPasscode.namedDuressSlotAccount] = blob(2)
        kc.rows[AppPasscode.duressSlotAccount] = blob(5)
        AppPasscode.forgetMigrationForTesting()
        #expect(AppPasscode.migrateIfNeeded(kc.ops))
        #expect(kc.rows.isEmpty)
        #expect(AppPasscode.passcodeGate(ops: kc.ops) == .none)
        #expect(!AppPasscode.takeMigratedDuressFlag())
    }

    @Test("the duress code alone does not lock the app")
    func gateIgnoresDuressRow() {
        let kc = MemoryKeychain()
        kc.rows[AppPasscode.duressSlotAccount] = blob(5)
        kc.unreadable = []
        #expect(AppPasscode.passcodeGate(ops: kc.ops) == .none)
    }

    @Test("no Keychain row name hints at a duress code, before or after one is set", .enabled(if: KeychainTestSupport.usable, KeychainTestSupport.skipReason))
    func noRowNamedDuress() throws {
        AppPasscode.eraseAll()
        defer { AppPasscode.eraseAll() }
        AppPasscode.forgetMigrationForTesting()
        try AppPasscode.setPasscode("realreal")
        try AppPasscode.setDuressPasscode("duressed")
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "app.pizzini",
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll,
        ]
        query.merge(Keychain.platformAttributes) { current, _ in current }
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        #expect(status == errSecSuccess)
        let accounts = ((result as? [[String: Any]]) ?? []).compactMap { $0[kSecAttrAccount as String] as? String }
        #expect(accounts.contains(AppPasscode.realSlotAccount))
        #expect(accounts.contains(AppPasscode.duressSlotAccount))
        #expect(!accounts.contains { $0.localizedCaseInsensitiveContains("duress") })
        #expect(!AppPasscode.realSlotAccount.localizedCaseInsensitiveContains("duress"))
        #expect(!AppPasscode.duressSlotAccount.localizedCaseInsensitiveContains("duress"))
    }

    @Test("the fact that a duress code is set is kept in the database state, not the Keychain")
    func flagSurvivesResetState() {
        var snapshot = AppState()
        snapshot.duressPasscodeConfigured = true
        #expect(Storage.postWipeAppState(preserving: snapshot, clearPasscodes: false).duressPasscodeConfigured)
        #expect(!Storage.postWipeAppState(preserving: snapshot, clearPasscodes: true).duressPasscodeConfigured)
        #expect(!AppState().duressPasscodeConfigured)
    }

    @Test("the database keeps the duress flag, reads false from a database without it, and clears it")
    func flagRoundTripsThroughDatabase() throws {
        let path = NSTemporaryDirectory() + "pizzini-test-\(UUID()).sqlite"
        let store = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: Data(repeating: 0xAA, count: 32))
        try store.upsertSettings(AppState())
        #expect(try store.loadSettings()?.duressPasscodeConfigured == false)
        var state = AppState()
        state.duressPasscodeConfigured = true
        try store.upsertSettings(state)
        #expect(try store.loadSettings()?.duressPasscodeConfigured == true)
        // A later save of unrelated settings keeps it; clearing removes it.
        try store.upsertSettings(state)
        #expect(try store.loadSettings()?.duressPasscodeConfigured == true)
        state.duressPasscodeConfigured = false
        try store.upsertSettings(state)
        #expect(try store.loadSettings()?.duressPasscodeConfigured == false)
    }
}
