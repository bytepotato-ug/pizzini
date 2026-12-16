import Foundation
import PizziniCryptoCore
import Security
import Testing
@testable import pizzini

// The settings screen must be able to tell a classical-only database key
// wrap from a hybrid one, and say why the hybrid wrap is missing. Software
// keys over an in-memory store, like DBKeyHybridWrapTests.

private final class Rows: DBKeyItemStore {
    var rows: [String: Data] = [:]
    var failWrites = false
    func lookup(account: String) -> KeychainLookup {
        rows[account].map { .found($0) } ?? .notFound
    }
    func write(_ data: Data, account: String) -> Bool {
        if failWrites { return false }
        rows[account] = data
        return true
    }
    func delete(account: String) -> Bool { rows[account] = nil; return true }
}

private struct KEMRefused: Error {}

@available(iOS 26.0, macOS 26.0, *)
private struct SwitchableFactory: DBKeyKEMFactory {
    final class Gate { var works = false }
    let gate: Gate
    func create() throws -> (key: DBKeyKEM, persisted: Data) {
        guard gate.works else { throw KEMRefused() }
        return try SoftwareMLKEM1024Factory().create()
    }
    func load(persisted: Data) throws -> DBKeyKEM {
        guard gate.works else { throw KEMRefused() }
        return try SoftwareMLKEM1024Factory().load(persisted: persisted)
    }
}

private func softwareKey() throws -> SecKey {
    let attrs: [String: Any] = [
        kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        kSecAttrKeySizeInBits as String: 256,
        kSecAttrIsPermanent as String: false,
    ]
    var err: Unmanaged<CFError>?
    return try #require(SecKeyCreateRandomKey(attrs as CFDictionary, &err))
}

@Suite("Wrap status")
struct WrapStatusTests {

    @available(iOS 26.0, macOS 26.0, *)
    @Test func failingFactoryIsReportedThenHybridAfterRetry() throws {
        let p = try softwareKey()
        let store = Rows()
        let gate = SwitchableFactory.Gate()
        let failures = HybridFailureLog()
        func manager() -> DBKeyWrapManager {
            DBKeyWrapManager(
                store: store, wrapAccount: "w", kemAccount: "k", p256: { p },
                kemFactory: SwitchableFactory(gate: gate), failures: failures,
            )
        }

        // First start: the factory throws, the seed is wrapped classically.
        let seed = try manager().unwrapOrCreateSeed()
        #expect(manager().format() == .legacyECIES)
        #expect(manager().status() == .legacyDespiteOS26(.kemKeyCreation("KEMRefused")))

        // Next start: the factory works, the migration moves to hybrid and the reason is gone.
        gate.works = true
        #expect(try manager().unwrapOrCreateSeed() == seed)
        #expect(manager().status() == .hybrid)
        #expect(failures.last == nil)
    }

    @available(iOS 26.0, macOS 26.0, *)
    @Test func failedStoreWriteIsReported() throws {
        let p = try softwareKey()
        let store = Rows()
        let manager = DBKeyWrapManager(
            store: store, wrapAccount: "w", kemAccount: "k", p256: { p },
            kemFactory: SoftwareMLKEM1024Factory(),
        )
        // Legacy row first, then a migration whose writes are refused.
        let legacyManager = DBKeyWrapManager(
            store: store, wrapAccount: "w", kemAccount: "k", p256: { p }, kemFactory: nil,
        )
        _ = try legacyManager.unwrapOrCreateSeed()
        store.failWrites = true
        _ = try manager.unwrapOrCreateSeed()
        #expect(manager.status() == .legacyDespiteOS26(.storeWrite))
    }

    @Test func osWithoutSecureEnclaveKEMIsExpectedLegacy() throws {
        let p = try softwareKey()
        let store = Rows()
        let manager = DBKeyWrapManager(
            store: store, wrapAccount: "w", kemAccount: "k", p256: { p }, kemFactory: nil,
        )
        _ = try manager.unwrapOrCreateSeed()
        #expect(manager.status() == .legacyExpected)
    }

    @Test func failureLogKeepsTheLastReasonAndNoKeyMaterial() {
        let log = HybridFailureLog()
        #expect(log.last == nil)
        log.record(.selfCheck)
        log.record(.unavailable(-25308))
        #expect(log.last == .unavailable(-25308))
        #expect(HybridFailureLog.describe(.kemKeyCreation("SomeError")) == "kem key creation failed (SomeError)")
        log.clear()
        #expect(log.last == nil)
    }
}
