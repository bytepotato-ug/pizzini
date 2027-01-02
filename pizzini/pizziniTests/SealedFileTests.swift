import CryptoKit
import Foundation
import PizziniCryptoCore
import Security
import Testing
@testable import pizzini

/// Sealed attachment files: round trip, tampering, wrong key, wrong path,
/// truncation, and the tie of the sealing key to the seed the wipe deletes.
nonisolated struct SealedFileTests {
    private func makeRoot() throws -> URL {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("pzsf-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root.appendingPathComponent("incoming/aa", isDirectory: true), withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: root.appendingPathComponent("incoming/bb", isDirectory: true), withIntermediateDirectories: true)
        return root
    }

    private let key = SymmetricKey(data: Data(repeating: 7, count: 32))

    @Test func roundTripAndLayout() throws {
        let root = try makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let url = root.appendingPathComponent("incoming/aa/photo.jpg")
        let plain = Data((0 ..< 5000).map { UInt8($0 % 251) })
        try SealedFile.write(plain, to: url, root: root, key: key)
        let raw = try Data(contentsOf: url)
        #expect(raw.count == plain.count + 33)
        #expect(Array(raw.prefix(5)) == [0x50, 0x5A, 0x53, 0x46, 0x01])
        #expect(raw.range(of: plain.prefix(64)) == nil)
        #expect(try SealedFile.read(url: url, root: root, key: key) == plain)
        #expect(SealedFile.plainSize(of: url) == UInt64(plain.count))
        #expect(SealedFile.isSealed(url))
    }

    @Test func sealingOverAPlaintextFileInPlaceKeepsItReadableAtThatPathOnly() throws {
        let root = try makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let url = root.appendingPathComponent("incoming/aa/old.pdf")
        let plain = Data("%PDF- plaintext from an earlier build".utf8)
        try plain.write(to: url)
        #expect(!SealedFile.isSealed(url))
        #expect(SealedFile.plainSize(of: url) == nil)
        try SealedFile.write(try Data(contentsOf: url), to: url, root: root, key: key)
        #expect(SealedFile.isSealed(url))
        #expect(try SealedFile.read(url: url, root: root, key: key) == plain)
        // The path is part of what the seal binds: the same bytes elsewhere do not open.
        let elsewhere = root.appendingPathComponent("incoming/bb/old.pdf")
        try FileManager.default.copyItem(at: url, to: elsewhere)
        #expect(throws: SealedFile.SealError.authenticationFailed) { _ = try SealedFile.read(url: elsewhere, root: root, key: key) }
    }

    @Test func emptyPayloadRoundTrips() throws {
        let root = try makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let url = root.appendingPathComponent("incoming/aa/empty.bin")
        try SealedFile.write(Data(), to: url, root: root, key: key)
        #expect(try SealedFile.read(url: url, root: root, key: key).isEmpty)
        #expect(SealedFile.plainSize(of: url) == 0)
    }

    @Test func sameInputSealsToDifferentBytes() throws {
        let root = try makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let url = root.appendingPathComponent("incoming/aa/x.bin")
        let plain = Data(repeating: 1, count: 100)
        try SealedFile.write(plain, to: url, root: root, key: key)
        let first = try Data(contentsOf: url)
        try SealedFile.write(plain, to: url, root: root, key: key)
        #expect(try Data(contentsOf: url) != first)
    }

    @Test func everyByteChangeIsRejected() throws {
        let root = try makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let url = root.appendingPathComponent("incoming/aa/f.bin")
        try SealedFile.write(Data("hello attachment".utf8), to: url, root: root, key: key)
        let good = try Data(contentsOf: url)
        for index in 0 ..< good.count {
            var bad = good
            bad[index] ^= 0x01
            try bad.write(to: url)
            #expect(throws: SealedFile.SealError.self, "byte \(index)") {
                _ = try SealedFile.read(url: url, root: root, key: key)
            }
        }
    }

    @Test func wrongKeyIsRejected() throws {
        let root = try makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let url = root.appendingPathComponent("incoming/aa/f.bin")
        try SealedFile.write(Data("secret".utf8), to: url, root: root, key: key)
        let other = SymmetricKey(data: Data(repeating: 8, count: 32))
        #expect(throws: SealedFile.SealError.authenticationFailed) {
            _ = try SealedFile.read(url: url, root: root, key: other)
        }
    }

    @Test func copyToAnotherPathIsRejected() throws {
        let root = try makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let url = root.appendingPathComponent("incoming/aa/f.bin")
        let moved = root.appendingPathComponent("incoming/bb/f.bin")
        let renamed = root.appendingPathComponent("incoming/aa/g.bin")
        try SealedFile.write(Data("secret".utf8), to: url, root: root, key: key)
        try FileManager.default.copyItem(at: url, to: moved)
        try FileManager.default.copyItem(at: url, to: renamed)
        #expect(throws: SealedFile.SealError.authenticationFailed) {
            _ = try SealedFile.read(url: moved, root: root, key: key)
        }
        #expect(throws: SealedFile.SealError.authenticationFailed) {
            _ = try SealedFile.read(url: renamed, root: root, key: key)
        }
        #expect(try SealedFile.read(url: url, root: root, key: key) == Data("secret".utf8))
    }

    @Test func truncatedAndForeignFilesAreRejected() throws {
        let root = try makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let url = root.appendingPathComponent("incoming/aa/f.bin")
        try SealedFile.write(Data(repeating: 9, count: 300), to: url, root: root, key: key)
        let good = try Data(contentsOf: url)
        for length in [0, 4, 5, 20, 32, 33, 34, good.count - 1, good.count - 16] {
            try good.prefix(length).write(to: url)
            #expect(throws: SealedFile.SealError.self, "length \(length)") {
                _ = try SealedFile.read(url: url, root: root, key: key)
            }
        }
        // A plaintext file (what older builds wrote) is never delivered.
        try Data("plain jpeg bytes, long enough to pass the length check ....".utf8).write(to: url)
        #expect(throws: SealedFile.SealError.notSealed) {
            _ = try SealedFile.read(url: url, root: root, key: key)
        }
        #expect(SealedFile.plainSize(of: url) == nil)
        #expect(!SealedFile.isSealed(url))
        #expect(SealedFile.plainSize(of: root.appendingPathComponent("incoming/aa/missing")) == nil)
    }

    @Test func pathOutsideRootIsRejected() throws {
        let root = try makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let outside = FileManager.default.temporaryDirectory.appendingPathComponent("pzsf-out-\(UUID().uuidString).bin")
        defer { try? FileManager.default.removeItem(at: outside) }
        #expect(throws: SealedFile.SealError.outsideRoot) {
            try SealedFile.write(Data("x".utf8), to: outside, root: root, key: key)
        }
        #expect(!FileManager.default.fileExists(atPath: outside.path))
    }

    @Test func versionOtherThanOneIsRejected() throws {
        let root = try makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let url = root.appendingPathComponent("incoming/aa/f.bin")
        try SealedFile.write(Data("x".utf8), to: url, root: root, key: key)
        var raw = try Data(contentsOf: url)
        raw[4] = 2
        try raw.write(to: url)
        #expect(throws: SealedFile.SealError.notSealed) {
            _ = try SealedFile.read(url: url, root: root, key: key)
        }
        #expect(SealedFile.plainSize(of: url) == nil)
    }

    @Test func largePayloadRoundTrips() throws {
        let root = try makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let url = root.appendingPathComponent("incoming/aa/big.bin")
        var plain = Data(count: 8 * 1024 * 1024)
        plain.withUnsafeMutableBytes { _ = SecRandomCopyBytes(kSecRandomDefault, $0.count, $0.baseAddress!) }
        try SealedFile.write(plain, to: url, root: root, key: key)
        #expect(try SealedFile.read(url: url, root: root, key: key) == plain)
    }

    @Test func oversizedPayloadIsRefused() throws {
        let root = try makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let url = root.appendingPathComponent("incoming/aa/huge.bin")
        let plain = Data(count: SealedFile.maxPlainBytes + 1)
        #expect(throws: SealedFile.SealError.tooLarge) {
            try SealedFile.write(plain, to: url, root: root, key: key)
        }
        #expect(!FileManager.default.fileExists(atPath: url.path))
    }
}

/// The vault and the derivation of the sealing key.
nonisolated struct AttachmentVaultTests {
    private final class MemStore: DBKeyItemStore {
        var rows: [String: Data] = [:]
        func lookup(account: String) -> KeychainLookup { rows[account].map { .found($0) } ?? .notFound }
        func write(_ data: Data, account: String) -> Bool { rows[account] = data; return true }
        func delete(account: String) -> Bool { rows[account] = nil; return true }
    }

    private func softwareP256() throws -> SecKey {
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrIsPermanent as String: false,
        ]
        var err: Unmanaged<CFError>?
        guard let k = SecKeyCreateRandomKey(attrs as CFDictionary, &err) else { throw DBKey.DBKeyError.wrapFailed }
        return k
    }

    private func bytes(_ k: SymmetricKey) -> Data { k.withUnsafeBytes { Data($0) } }

    /// Fixed vector so the derivation cannot drift between builds or platforms:
    /// HKDF-SHA256, empty salt, info "pizzini.attachment-seal.v1", 32 bytes.
    @Test func derivationMatchesFixedConstruction() {
        let seed = Data(repeating: 0x42, count: 32)
        let expected = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: seed),
            salt: Data(),
            info: Data("pizzini.attachment-seal.v1".utf8),
            outputByteCount: 32,
        )
        #expect(bytes(DBKey.attachmentSealingKey(fromSeed: seed)) == bytes(expected))
        #expect(bytes(DBKey.attachmentSealingKey(fromSeed: seed)).count == 32)
        var other = seed
        other[0] ^= 1
        #expect(bytes(DBKey.attachmentSealingKey(fromSeed: other)) != bytes(DBKey.attachmentSealingKey(fromSeed: seed)))
        // Not the seed itself and not the database key's input.
        #expect(bytes(DBKey.attachmentSealingKey(fromSeed: seed)) != seed)
    }

    /// The point of deriving from the seed: deleting the wrap row (which is
    /// what the wipe does) makes the next key a different one, so files sealed
    /// before cannot be opened any more.
    @Test func keyDiesWithTheWrapRow() throws {
        let store = MemStore()
        let p256 = try softwareP256()
        let wrap = DBKeyWrapManager(
            store: store,
            wrapAccount: DBKey.wrapAccount,
            kemAccount: DBKey.kemAccount,
            p256: { p256 },
            kemFactory: nil,
        )
        let first = try DBKey.deriveAttachmentSealingKey(wrap: wrap)
        let again = try DBKey.deriveAttachmentSealingKey(wrap: wrap)
        #expect(bytes(first) == bytes(again))
        #expect(store.rows[DBKey.wrapAccount] != nil)

        let root = FileManager.default.temporaryDirectory.appendingPathComponent("pzsf-v-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let url = root.appendingPathComponent("f.bin")
        try SealedFile.write(Data("before the wipe".utf8), to: url, root: root, key: first)

        _ = store.delete(account: DBKey.wrapAccount)
        let afterWipe = try DBKey.deriveAttachmentSealingKey(wrap: wrap)
        #expect(bytes(afterWipe) != bytes(first))
        #expect(throws: SealedFile.SealError.authenticationFailed) {
            _ = try SealedFile.read(url: url, root: root, key: afterWipe)
        }
    }

    @Test func eraseKeyMaterialDeletesTheRowTheKeyIsDerivedFrom() throws {
        let dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("pizzini")
        let source = try String(contentsOf: dir.appendingPathComponent("DBKey.swift"), encoding: .utf8)
        let erase = try #require(source.range(of: "static func eraseKeyMaterial()"))
        let body = source[erase.upperBound...].prefix(2000)
        #expect(body.contains("Keychain.delete(account: wrapAccount)"))
        let derive = try #require(source.range(of: "static func deriveAttachmentSealingKey("))
        #expect(source[derive.upperBound...].prefix(600).contains("wrap.unwrapOrCreateSeed()"))
        let storage = try String(contentsOf: dir.appendingPathComponent("Storage.swift"), encoding: .utf8)
        let forget = try #require(storage.range(of: "AttachmentVault.shared.forget()"))
        let eraseCall = try #require(storage.range(of: "DBKey.eraseKeyMaterial()"))
        #expect(forget.lowerBound < eraseCall.lowerBound)
    }

    @Test func vaultCachesAndForgets() throws {
        let counter = Counter()
        let vault = AttachmentVault(derive: {
            counter.bump()
            return SymmetricKey(data: Data(repeating: UInt8(truncatingIfNeeded: counter.value), count: 32))
        })
        #expect(!vault.isLoaded)
        let a = try vault.key()
        let b = try vault.key()
        #expect(bytes(a) == bytes(b))
        #expect(counter.value == 1)
        vault.forget()
        #expect(!vault.isLoaded)
        let c = try vault.key()
        #expect(counter.value == 2)
        #expect(bytes(c) != bytes(a))
    }

    @Test func failedDerivationCachesNothingAndThrows() {
        struct Boom: Error {}
        let vault = AttachmentVault(derive: { throw Boom() })
        #expect(throws: Boom.self) { _ = try vault.key() }
        #expect(!vault.isLoaded)
    }

    private final class Counter: @unchecked Sendable {
        private let lock = NSLock()
        private var n = 0
        func bump() { lock.lock(); n += 1; lock.unlock() }
        var value: Int { lock.lock(); defer { lock.unlock() }; return n }
    }
}
