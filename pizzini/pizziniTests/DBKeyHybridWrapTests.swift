import CryptoKit
import Foundation
import PizziniCryptoCore
import Security
import Testing
@testable import pizzini

// Tests for the hybrid (P-256 + ML-KEM-1024) seed wrap of `DBKey`.
//
// Everything here runs with SOFTWARE keys over an in-memory item store, so
// it runs on the simulator and in the macOS CI job (no Secure Enclave, no
// Keychain entitlement). What it cannot show is the Secure Enclave side:
// see `secureEnclaveRoundTripWhereAvailable` and the report in the commit.

/// In-memory Keychain stand-in. `mutationLimit` simulates a process
/// death: the first `limit` mutations apply, every later one is dropped
/// (reads still work, the process "died" so nobody acts on them).
private final class MemStore: DBKeyItemStore {
    var rows: [String: Data]
    var mutations = 0
    var mutationLimit: Int?
    /// Accounts whose NEXT hybrid-looking write is stored corrupted.
    var corruptNextHybridWriteFor: String?

    init(rows: [String: Data] = [:], mutationLimit: Int? = nil) {
        self.rows = rows
        self.mutationLimit = mutationLimit
    }

    private func allowMutation() -> Bool {
        defer { mutations += 1 }
        if let limit = mutationLimit, mutations >= limit { return false }
        return true
    }

    /// Accounts that read as "cannot be read right now" (a locked Keychain), with the status.
    var unreadable: OSStatus?
    var lookups = 0
    func lookup(account: String) -> KeychainLookup {
        lookups += 1
        if let status = unreadable { return .unavailable(status) }
        return rows[account].map { .found($0) } ?? .notFound
    }
    func write(_ data: Data, account: String) -> Bool {
        guard allowMutation() else { return false }
        if corruptNextHybridWriteFor == account, DBKeyHybridWrap.hasMagic(data) {
            corruptNextHybridWriteFor = nil
            var bad = data
            bad[bad.startIndex + 100] ^= 0xFF
            rows[account] = bad
            return true
        }
        rows[account] = data
        return true
    }
    func delete(account: String) -> Bool {
        guard allowMutation() else { return false }
        rows[account] = nil
        return true
    }
}

private func softwareP256() throws -> SecKey {
    let attrs: [String: Any] = [
        kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        kSecAttrKeySizeInBits as String: 256,
        kSecAttrIsPermanent as String: false,
    ]
    var err: Unmanaged<CFError>?
    guard let k = SecKeyCreateRandomKey(attrs as CFDictionary, &err) else {
        throw DBKey.DBKeyError.wrapFailed
    }
    return k
}

private let wrapAcct = "db-key-wrap"
private let kemAcct = "db-key-wrap-kem"

@Suite("DBKey hybrid wrap")
struct DBKeyHybridWrapTests {

    @available(iOS 26.0, macOS 26.0, *)
    private func manager(
        _ store: DBKeyItemStore,
        _ p256: SecKey,
        hybrid: Bool = true,
    ) -> DBKeyWrapManager {
        DBKeyWrapManager(
            store: store,
            wrapAccount: wrapAcct,
            kemAccount: kemAcct,
            p256: { p256 },
            kemFactory: hybrid ? SoftwareMLKEM1024Factory() : nil,
        )
    }

    @available(iOS 26.0, macOS 26.0, *)
    private func recipient() throws -> DBKeyHybridRecipient {
        DBKeyHybridRecipient(p256: try softwareP256(), kem: SoftwareMLKEM1024Key(key: try MLKEM1024.PrivateKey()))
    }

    // MARK: combiner

    @available(iOS 26.0, macOS 26.0, *)
    @Test func combinerNeedsBothSecrets() throws {
        let a = Data(repeating: 1, count: 32)
        let b = Data(repeating: 2, count: 32)
        let ctx = Data("ctx".utf8)
        func bytes(_ k: SymmetricKey) -> Data { k.withUnsafeBytes { Data($0) } }
        let base = bytes(try DBKeyHybridWrap.combine(ecdhSecret: a, kemSecret: b, context: ctx))
        #expect(base.count == 32)

        var a2 = a; a2[0] ^= 1
        var b2 = b; b2[31] ^= 1
        #expect(bytes(try DBKeyHybridWrap.combine(ecdhSecret: a2, kemSecret: b, context: ctx)) != base)
        #expect(bytes(try DBKeyHybridWrap.combine(ecdhSecret: a, kemSecret: b2, context: ctx)) != base)
        // The two inputs are not interchangeable.
        #expect(bytes(try DBKeyHybridWrap.combine(ecdhSecret: b, kemSecret: a, context: ctx)) != base)
        // Context binds too.
        #expect(bytes(try DBKeyHybridWrap.combine(ecdhSecret: a, kemSecret: b, context: Data("other".utf8))) != base)
        // Deterministic.
        #expect(bytes(try DBKeyHybridWrap.combine(ecdhSecret: a, kemSecret: b, context: ctx)) == base)
    }

    @available(iOS 26.0, macOS 26.0, *)
    @Test func combinerRejectsWrongLengths() {
        let ok = Data(repeating: 1, count: 32)
        #expect(throws: DBKeyHybridWrap.WrapError.badSecretLength) {
            _ = try DBKeyHybridWrap.combine(ecdhSecret: Data(count: 31), kemSecret: ok, context: Data())
        }
        #expect(throws: DBKeyHybridWrap.WrapError.badSecretLength) {
            _ = try DBKeyHybridWrap.combine(ecdhSecret: ok, kemSecret: Data(), context: Data())
        }
    }

    // MARK: format

    @available(iOS 26.0, macOS 26.0, *)
    @Test func roundTripAndLayout() throws {
        let r = try recipient()
        let seed = Data((0..<32).map { UInt8($0) })
        let blob = try DBKeyHybridWrap.wrap(seed: seed, recipient: r)
        #expect(blob.count == DBKeyHybridWrap.totalLength)
        #expect(blob.count == 1700)
        #expect(blob.prefix(5) == Data("PZDBW".utf8))
        #expect(blob[5] == 2)
        #expect(blob[6] == 1)
        #expect(DBKeyWrapManager.classify(blob) == .hybridV2)
        #expect(try DBKeyHybridWrap.unwrap(blob, recipient: r) == seed)
        // Fresh randomness each time.
        let blob2 = try DBKeyHybridWrap.wrap(seed: seed, recipient: r)
        #expect(blob2 != blob)
        #expect(try DBKeyHybridWrap.unwrap(blob2, recipient: r) == seed)
    }

    @available(iOS 26.0, macOS 26.0, *)
    @Test func eitherRecipientKeyAloneCannotOpen() throws {
        let r = try recipient()
        let seed = Data(repeating: 7, count: 32)
        let blob = try DBKeyHybridWrap.wrap(seed: seed, recipient: r)
        // Right P-256, wrong ML-KEM: the quantum attacker who broke P-256
        // but has no ML-KEM key.
        let wrongKEM = DBKeyHybridRecipient(p256: r.p256, kem: SoftwareMLKEM1024Key(key: try MLKEM1024.PrivateKey()))
        #expect(throws: (any Error).self) { _ = try DBKeyHybridWrap.unwrap(blob, recipient: wrongKEM) }
        // Right ML-KEM, wrong P-256.
        let wrongP256 = DBKeyHybridRecipient(p256: try softwareP256(), kem: r.kem)
        #expect(throws: (any Error).self) { _ = try DBKeyHybridWrap.unwrap(blob, recipient: wrongP256) }
    }

    @available(iOS 26.0, macOS 26.0, *)
    @Test func everyRegionIsAuthenticated() throws {
        let r = try recipient()
        let blob = try DBKeyHybridWrap.wrap(seed: Data(repeating: 9, count: 32), recipient: r)
        // header (version/suite), ephemeral key, KEM ciphertext, GCM box.
        for index in [5, 6, 20, 71, 100, 1639, 1640, 1670, 1699] {
            var bad = blob
            bad[index] ^= 0x01
            #expect(throws: (any Error).self, "byte \(index)") {
                _ = try DBKeyHybridWrap.unwrap(bad, recipient: r)
            }
        }
        #expect(throws: (any Error).self) { _ = try DBKeyHybridWrap.unwrap(blob.dropLast(), recipient: r) }
        #expect(throws: (any Error).self) { _ = try DBKeyHybridWrap.unwrap(blob + Data([0]), recipient: r) }
    }

    @available(iOS 26.0, macOS 26.0, *)
    @Test func futureVersionIsClassifiedUnknownNotLegacy() throws {
        let r = try recipient()
        var blob = try DBKeyHybridWrap.wrap(seed: Data(repeating: 1, count: 32), recipient: r)
        blob[5] = 3
        #expect(DBKeyWrapManager.classify(blob) == .unknown)
        blob[5] = 2
        blob[6] = 9
        #expect(DBKeyWrapManager.classify(blob) == .unknown)
        // A real legacy ECIES blob is never mistaken for hybrid.
        let m = manager(MemStore(), try softwareP256(), hybrid: false)
        let l = try m.legacyWrap(Data(repeating: 3, count: 32))
        #expect(DBKeyWrapManager.classify(l) == .legacyECIES)
    }

    @available(iOS 26.0, macOS 26.0, *)
    @Test func unknownFormatIsNeverTouched() throws {
        let p = try softwareP256()
        let r = DBKeyHybridRecipient(p256: p, kem: SoftwareMLKEM1024Key(key: try MLKEM1024.PrivateKey()))
        var future = try DBKeyHybridWrap.wrap(seed: Data(repeating: 1, count: 32), recipient: r)
        future[5] = 3
        let store = MemStore(rows: [wrapAcct: future])
        let m = manager(store, p)
        #expect(throws: DBKey.DBKeyError.self) { _ = try m.unwrapOrCreateSeed() }
        #expect(store.rows[wrapAcct] == future)
        #expect(store.mutations == 0)
    }

    // MARK: fresh install

    @available(iOS 26.0, macOS 26.0, *)
    @Test func freshInstallOnCapableOSWritesHybrid() throws {
        let p = try softwareP256()
        let store = MemStore()
        let m = manager(store, p)
        let seed = try m.unwrapOrCreateSeed()
        #expect(seed.count == 32)
        #expect(m.format() == .hybridV2)
        #expect(store.rows[kemAcct] != nil)
        #expect(try m.unwrapOrCreateSeed() == seed)
        // A fresh manager (new process) opens it from the store alone.
        #expect(try manager(store, p).unwrapOrCreateSeed() == seed)
    }

    // MARK: older OS path

    @available(iOS 26.0, macOS 26.0, *)
    @Test func olderOSKeepsLegacyEciesUnchanged() throws {
        let p = try softwareP256()
        let store = MemStore()
        let m = manager(store, p, hybrid: false)
        let seed = try m.unwrapOrCreateSeed()
        let blob = try #require(store.rows[wrapAcct])
        #expect(m.format() == .legacyECIES)
        #expect(store.rows[kemAcct] == nil)
        // The row is exactly what the pre-hybrid builds wrote: plain
        // ECIES openable with the stock SecKey call.
        var err: Unmanaged<CFError>?
        let plain = SecKeyCreateDecryptedData(
            p, .eciesEncryptionStandardX963SHA256AESGCM, blob as CFData, &err,
        ) as Data?
        #expect(plain == seed)
        // Repeated use never migrates and never writes.
        let before = store.mutations
        #expect(try m.unwrapOrCreateSeed() == seed)
        #expect(try m.unwrapOrCreateSeed() == seed)
        #expect(store.mutations == before)
        #expect(store.rows[wrapAcct] == blob)
    }

    @available(iOS 26.0, macOS 26.0, *)
    @Test func olderOSCannotOpenHybridRowButDeletesNothing() throws {
        let p = try softwareP256()
        let store = MemStore()
        let seed = try manager(store, p).unwrapOrCreateSeed()
        let hybridBlob = try #require(store.rows[wrapAcct])
        // The same rows seen by a build/OS without the hybrid factory.
        let old = manager(store, p, hybrid: false)
        #expect(old.format() == .hybridV2)
        #expect(throws: DBKey.DBKeyError.self) { _ = try old.unwrapOrCreateSeed() }
        #expect(store.rows[wrapAcct] == hybridBlob)
        #expect(store.rows[kemAcct] != nil)
        // Back on the capable build everything opens again.
        #expect(try manager(store, p).unwrapOrCreateSeed() == seed)
    }

    /// What a pre-hybrid build does with the new row: it hands the blob to
    /// `SecKeyCreateDecryptedData`, which fails. That is the only reader.
    @available(iOS 26.0, macOS 26.0, *)
    @Test func legacyReaderFailsOnHybridRow() throws {
        let p = try softwareP256()
        let store = MemStore()
        _ = try manager(store, p).unwrapOrCreateSeed()
        let blob = try #require(store.rows[wrapAcct])
        var err: Unmanaged<CFError>?
        let plain = SecKeyCreateDecryptedData(
            p, .eciesEncryptionStandardX963SHA256AESGCM, blob as CFData, &err,
        )
        #expect(plain == nil)
    }

    // MARK: migration

    @available(iOS 26.0, macOS 26.0, *)
    private func legacyState() throws -> (MemStore, SecKey, Data, Data) {
        let p = try softwareP256()
        let store = MemStore()
        let seed = try manager(store, p, hybrid: false).unwrapOrCreateSeed()
        let legacy = try #require(store.rows[wrapAcct])
        return (store, p, seed, legacy)
    }

    @available(iOS 26.0, macOS 26.0, *)
    @Test func migrationRewrapsAndKeepsSeed() throws {
        let (store, p, seed, legacy) = try legacyState()
        let m = manager(store, p)
        #expect(try m.unwrapOrCreateSeed() == seed)   // returns the same seed
        #expect(m.format() == .hybridV2)
        #expect(store.rows[wrapAcct] != legacy)
        #expect(store.rows[kemAcct] != nil)
        // Idempotent: no further writes.
        let before = store.mutations
        #expect(try m.unwrapOrCreateSeed() == seed)
        #expect(store.mutations == before)
    }

    @available(iOS 26.0, macOS 26.0, *)
    @Test func migrationDerivesSameAndLegacyCiphertextIsGone() throws {
        let (store, p, seed, legacy) = try legacyState()
        _ = try manager(store, p).unwrapOrCreateSeed()
        // The old P-256-only ciphertext must not survive anywhere: it
        // would defeat the point of the rewrap.
        #expect(!store.rows.values.contains(legacy))
        // And the seed still opens via the hybrid row.
        #expect(try manager(store, p).unwrapOrCreateSeed() == seed)
    }

    /// Crash at every mutation of the migration: whichever prefix of the
    /// writes landed, the next launch opens the SAME seed, and a further
    /// launch converges to hybrid.
    @available(iOS 26.0, macOS 26.0, *)
    @Test func migrationCrashPoints() throws {
        // First measure how many mutations an uninterrupted run makes.
        let (cleanStore, cp, _, _) = try legacyState()
        let baseline = cleanStore.mutations
        _ = try manager(cleanStore, cp).unwrapOrCreateSeed()
        let total = cleanStore.mutations - baseline
        #expect(total >= 2)  // kem handle + wrap row

        for k in 0...total {
            let (store, p, seed, _) = try legacyState()
            store.mutationLimit = store.mutations + k       // die after k mutations
            // The "dying" process may still hand out the seed; it must be right.
            #expect(try manager(store, p).unwrapOrCreateSeed() == seed, "crash point \(k)")
            // Restart: new process, store works again.
            store.mutationLimit = nil
            #expect(try manager(store, p).unwrapOrCreateSeed() == seed, "restart after crash point \(k)")
            #expect(manager(store, p).format() == .hybridV2, "converged after crash point \(k)")
            #expect(try manager(store, p).unwrapOrCreateSeed() == seed)
        }
    }

    @available(iOS 26.0, macOS 26.0, *)
    @Test func freshInstallCrashPoints() throws {
        let p0 = try softwareP256()
        let s0 = MemStore()
        _ = try manager(s0, p0).unwrapOrCreateSeed()
        let total = s0.mutations
        for k in 0...total {
            let p = try softwareP256()
            let store = MemStore(mutationLimit: k)
            let handedOut = try? manager(store, p).unwrapOrCreateSeed()
            store.mutationLimit = nil
            // After restart there is a consistent wrap: either none (the
            // install starts over) or one that opens. A seed that was
            // handed out before the death and never persisted is simply
            // never used for data (the DB is created after the wrap).
            let m = manager(store, p)
            let seed = try m.unwrapOrCreateSeed()
            #expect(try m.unwrapOrCreateSeed() == seed, "crash point \(k)")
            if store.rows[wrapAcct] != nil, k >= total { #expect(handedOut == seed) }
        }
    }

    @available(iOS 26.0, macOS 26.0, *)
    @Test func readBackMismatchRestoresLegacy() throws {
        let (store, p, seed, legacy) = try legacyState()
        store.corruptNextHybridWriteFor = wrapAcct
        let m = manager(store, p)
        #expect(try m.unwrapOrCreateSeed() == seed)
        #expect(store.rows[wrapAcct] == legacy)         // rolled back
        #expect(m.format() == .legacyECIES)
        // Next launch retries and succeeds.
        #expect(try m.unwrapOrCreateSeed() == seed)
        #expect(m.format() == .hybridV2)
    }

    @available(iOS 26.0, macOS 26.0, *)
    @Test func lostOrCorruptKEMHandleWhileLegacyIsRecreated() throws {
        let (store, p, seed, _) = try legacyState()
        store.rows[kemAcct] = Data([1, 2, 3])           // unloadable handle
        let m = manager(store, p)
        #expect(try m.unwrapOrCreateSeed() == seed)
        #expect(m.format() == .hybridV2)
        #expect(try manager(store, p).unwrapOrCreateSeed() == seed)
    }

    @available(iOS 26.0, macOS 26.0, *)
    @Test func hybridRowWithLostHandleFailsAndDeletesNothing() throws {
        let p = try softwareP256()
        let store = MemStore()
        _ = try manager(store, p).unwrapOrCreateSeed()
        let blob = try #require(store.rows[wrapAcct])
        store.rows[kemAcct] = nil
        let before = store.mutations
        #expect(throws: DBKey.DBKeyError.self) { _ = try manager(store, p).unwrapOrCreateSeed() }
        #expect(store.rows[wrapAcct] == blob)
        #expect(store.mutations == before)
    }

    // MARK: malformed stored handle (must never reach CryptoKit's decoders)

    /// Every malformed class of the `db-key-wrap-kem` row, with the wrap
    /// still legacy: the handle is replaced, the seed survives.
    @available(iOS 26.0, macOS 26.0, *)
    @Test func malformedHandleClassesWhileLegacy() throws {
        let good64 = Data(repeating: 7, count: 64)
        var badSum = DBKeyWrapManager.sealHandle(good64); badSum[10] ^= 1
        let cases: [(String, Data)] = [
            ("empty", Data()),
            ("short junk", Data([1, 2, 3])),
            ("wrong magic", Data("XXXXX".utf8) + Data([1]) + Data(count: 32) + good64),
            ("wrong version", Data("PZKEM".utf8) + Data([9]) + Data(count: 32) + good64),
            ("bad checksum", badSum),
            ("truncated envelope", Data(DBKeyWrapManager.sealHandle(good64).dropLast(5))),
            ("header only", Data(DBKeyWrapManager.sealHandle(good64).prefix(38))),
            // Valid envelope, handle of the wrong length: the factory guard.
            ("valid envelope, 3 byte seed", DBKeyWrapManager.sealHandle(Data([1, 2, 3]))),
            ("valid envelope, 65 byte seed", DBKeyWrapManager.sealHandle(Data(repeating: 1, count: 65))),
            ("valid envelope, empty handle", DBKeyWrapManager.sealHandle(Data())),
        ]
        for (name, bytes) in cases {
            let (store, p, seed, _) = try legacyState()
            store.rows[kemAcct] = bytes
            let m = manager(store, p)
            #expect(try m.unwrapOrCreateSeed() == seed, Comment(rawValue: name))
            #expect(m.format() == .hybridV2, Comment(rawValue: name))
            #expect(try manager(store, p).unwrapOrCreateSeed() == seed, Comment(rawValue: name))
        }
    }

    /// Same classes against a hybrid row: error, no trap, nothing deleted.
    @available(iOS 26.0, macOS 26.0, *)
    @Test func malformedHandleClassesWhileHybridFailCleanly() throws {
        let p = try softwareP256()
        let base = MemStore()
        let seed = try manager(base, p).unwrapOrCreateSeed()
        let blob = try #require(base.rows[wrapAcct])
        let good = try #require(base.rows[kemAcct])
        let bad: [Data] = [
            Data(), Data([0]), Data(good.dropLast()), Data(good.prefix(20)),
            DBKeyWrapManager.sealHandle(Data([1, 2, 3])),
            // Well-formed seed but a different key: authentication fails.
            DBKeyWrapManager.sealHandle(Data(repeating: 3, count: 64)),
        ]
        for b in bad {
            let store = MemStore(rows: [wrapAcct: blob, kemAcct: b])
            #expect(throws: DBKey.DBKeyError.self) { _ = try manager(store, p).unwrapOrCreateSeed() }
            #expect(store.rows[wrapAcct] == blob)
            #expect(store.mutations == 0)
        }
        #expect(try manager(MemStore(rows: [wrapAcct: blob, kemAcct: good]), p).unwrapOrCreateSeed() == seed)
    }

    @available(iOS 26.0, macOS 26.0, *)
    @Test func handleEnvelopeRoundTrip() {
        let h = Data((0..<64).map { UInt8($0) })
        #expect(DBKeyWrapManager.openHandle(DBKeyWrapManager.sealHandle(h)) == h)
        #expect(DBKeyWrapManager.openHandle(Data()) == nil)
    }

    /// Wrong-sized KEM inputs are refused before CryptoKit sees them.
    @available(iOS 26.0, macOS 26.0, *)
    @Test func kemInputLengthsAreChecked() throws {
        let k = try SoftwareMLKEM1024Factory().create().key
        for n in [0, 1, 1567, 1569, 3000] {
            #expect(throws: DBKeyHybridWrap.WrapError.malformed) { _ = try k.decapsulate(Data(count: n)) }
        }
        for n in [0, 1, 63, 65, 96] {
            #expect(throws: DBKeyHybridWrap.WrapError.malformed) {
                _ = try SoftwareMLKEM1024Factory().load(persisted: Data(count: n))
            }
        }
    }

    /// Tampering any byte of a stored wrap (incl. the KEM ciphertext, with
    /// its length intact) fails authentication, never traps.
    @available(iOS 26.0, macOS 26.0, *)
    @Test func tamperedStoredWrapFailsCleanlyEverywhere() throws {
        let p = try softwareP256()
        let store = MemStore()
        _ = try manager(store, p).unwrapOrCreateSeed()
        let blob = try #require(store.rows[wrapAcct])
        for i in stride(from: 0, to: blob.count, by: 37) {
            var t = blob; t[i] ^= 0x80
            let s2 = MemStore(rows: [wrapAcct: t, kemAcct: store.rows[kemAcct]!])
            #expect(throws: (any Error).self, "byte \(i)") { _ = try manager(s2, p).unwrapOrCreateSeed() }
            #expect(s2.mutations == 0)
        }
    }

    // MARK: unreadable rows are not absent rows

    /// A Keychain that cannot be read (before the first unlock after a restart) must never lead to a new seed: that would
    /// orphan the database the old seed keys. Nothing is created, nothing is written.
    @available(iOS 26.0, macOS 26.0, *)
    @Test(arguments: [true, false])
    func unreadableWrapRowCreatesNothing(hybrid: Bool) throws {
        let store = MemStore()
        store.unreadable = -25308
        let m = manager(store, try softwareP256(), hybrid: hybrid)
        do {
            _ = try m.unwrapOrCreateSeed()
            Issue.record("an unreadable wrap row must not produce a seed")
        } catch DBKey.DBKeyError.keychainUnavailable(let status) {
            #expect(status == -25308)
        }
        #expect(store.mutations == 0, "no row written")
        #expect(store.rows.isEmpty)
        // Once the Keychain is readable again, the existing row is used, not replaced.
        store.unreadable = nil
        let seed = try m.unwrapOrCreateSeed()
        store.unreadable = -25308
        #expect(throws: DBKey.DBKeyError.self) { _ = try m.unwrapOrCreateSeed() }
        store.unreadable = nil
        #expect(try m.unwrapOrCreateSeed() == seed)
    }

    /// An unreadable ML-KEM handle row on a legacy wrap must not be replaced by a fresh handle (the rewrap is skipped).
    @available(iOS 26.0, macOS 26.0, *)
    @Test func unreadableKEMHandleIsNotReplaced() throws {
        let p = try softwareP256()
        let store = MemStore()
        let legacyManager = manager(store, p, hybrid: false)
        let seed = try legacyManager.unwrapOrCreateSeed()
        let legacyBlob = try #require(store.rows[wrapAcct])
        store.rows[kemAcct] = Data([9, 9, 9])
        let before = store.rows
        store.unreadable = -25308
        #expect(manager(store, p).migrateToHybridBestEffort(seed: seed, legacyBlob: legacyBlob) == false)
        #expect(store.rows == before)
        #expect(store.mutations == 1)
    }

    @Test func keyMaterialStateTellsAbsentFromUnreadable() {
        func state(_ wrap: KeychainLookup, _ salt: KeychainLookup) -> DBKey.KeyMaterialState {
            DBKey.keyMaterialState(lookup: { $0 == DBKey.wrapAccount ? wrap : salt })
        }
        let d = Data([1])
        #expect(state(.found(d), .found(d)) == .present)
        #expect(state(.notFound, .found(d)) == .absent)
        #expect(state(.notFound, .notFound) == .absent)
        #expect(state(.found(d), .notFound) == .absent)
        #expect(state(.unavailable(-25308), .found(d)) == .unavailable(-25308))
        #expect(state(.unavailable(-25308), .notFound) == .unavailable(-25308))
        #expect(state(.found(d), .unavailable(-25291)) == .unavailable(-25291))
    }

    // MARK: Secure Enclave (device only)

    /// Runs only where the Secure Enclave can create an ML-KEM key (a
    /// device). On the simulator creation fails and the test returns
    /// without asserting anything: it proves nothing there.
    @available(iOS 26.0, macOS 26.0, *)
    @Test func secureEnclaveRoundTripWhereAvailable() throws {
        guard let made = try? SecureEnclaveMLKEM1024Factory().create() else { return }
        let reloaded = try SecureEnclaveMLKEM1024Factory().load(persisted: made.persisted)
        let r = DBKeyHybridRecipient(p256: try softwareP256(), kem: reloaded)
        let seed = Data(repeating: 5, count: 32)
        let blob = try DBKeyHybridWrap.wrap(seed: seed, recipient: r)
        #expect(try DBKeyHybridWrap.unwrap(blob, recipient: r) == seed)
    }
}
