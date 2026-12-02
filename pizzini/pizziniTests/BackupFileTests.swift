import CryptoKit
import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// The encrypted backup file (docs/PROTOCOL.md 21.2).
@Suite("Backup file format", .serialized)
struct BackupFileTests {
    /// One real Argon2id derivation per suite run: the parameters are the
    /// production ones (the reader refuses anything weaker), so each costs about a second.
    private static let key = RecoveryKey(bytes: Data((0..<16).map { UInt8($0 &* 7 &+ 1) }))
    private static let setSalt = Data((0..<32).map { UInt8($0 &+ 100) })
    private static let params = BackupCrypto.productionParams
    private static let setKey: SymmetricKey = {
        try! BackupCrypto.deriveSetKey(recoveryKey: key.bytes, setSalt: setSalt, params: params)
    }()

    private func tempURL() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("pz-test-\(UUID().uuidString).pzbackup")
    }

    private func payload(_ n: Int) -> Data { Data((0..<n).map { UInt8(truncatingIfNeeded: $0 &* 31 &+ ($0 >> 8)) }) }

    private func write(_ plain: Data, to url: URL) async throws {
        let w = try BackupFileWriter(url: url, setKey: Self.setKey, setSalt: Self.setSalt, params: Self.params,
                                     totalPlaintextLength: UInt64(plain.count))
        var offset = 0
        while offset < plain.count {
            let end = min(offset + BackupHeader.chunkSize, plain.count)
            try w.write(chunk: plain.subdata(in: offset..<end))
            offset = end
        }
        try w.finish()
    }

    private func readAll(_ url: URL, setKey: SymmetricKey = BackupFileTests.setKey) throws -> Data {
        let r = try BackupFileReader(url: url)
        r.open(setKey: setKey)
        let it = try r.makeIterator()
        var out = Data()
        while let c = try it.next() { out.append(c) }
        return out
    }

    @Test("round trip with the recovery key, several chunk counts", arguments: [1, 65_535, 65_536, 65_537, 3 * 65_536 + 5])
    func roundTrip(size: Int) async throws {
        let url = tempURL(); defer { try? FileManager.default.removeItem(at: url) }
        let plain = payload(size)
        try await write(plain, to: url)
        let reader = try BackupFileReader(url: url)
        try reader.open(recoveryKey: Self.key)       // real Argon2id path
        let it = try reader.makeIterator()
        var out = Data()
        while let c = try it.next() { out.append(c) }
        #expect(out == plain)
        #expect(reader.header.chunkCount == UInt32((size + 65_535) / 65_536))
        #expect(reader.header.totalPlaintextLength == UInt64(size))
        // The file is hardened: excluded from backups. The exclusion IS the extended attribute
        // com.apple.metadata:com_apple_backup_excludeItem that setting `isExcludedFromBackup` writes. Measured on the
        // macOS 26 CI runner (2026-12-02): the attribute is on the file (61 bytes) and setting it again succeeds, but
        // reading `isExcludedFromBackup` back inside the sandbox container's tmp says false; macOS 27 says true. So
        // the test accepts either the read-back value or the attribute itself, and fails only when neither is there.
        var fresh = URL(fileURLWithPath: url.path)
        fresh.removeAllCachedResourceValues()
        let values = try fresh.resourceValues(forKeys: [.isExcludedFromBackupKey])
        let excluded = values.isExcludedFromBackup == true || Self.hasExclusionAttribute(url)
        #expect(excluded, "not excluded from backups; \(Self.exclusionDiagnosis(url))")
    }

    private static func hasExclusionAttribute(_ url: URL) -> Bool {
        getxattr(url.path, "com.apple.metadata:com_apple_backup_excludeItem", nil, 0, 0, 0) > 0
    }

    /// What the file system says about the backup exclusion of `url`, for a failure message.
    private static func exclusionDiagnosis(_ url: URL) -> String {
        let name = "com.apple.metadata:com_apple_backup_excludeItem"
        let size = getxattr(url.path, name, nil, 0, 0, 0)
        var probe = url
        var v = URLResourceValues()
        v.isExcludedFromBackup = true
        let setError: String
        do { try probe.setResourceValues(v); setError = "a second set succeeded" } catch { setError = "a second set threw \(error)" }
        return "exclusion xattr \(size >= 0 ? "present (\(size) bytes)" : "absent (errno \(errno))"); \(setError); path \(url.path)"
    }

    @Test("a wrong recovery key is rejected at the first chunk")
    func wrongKey() async throws {
        let url = tempURL(); defer { try? FileManager.default.removeItem(at: url) }
        try await write(payload(100_000), to: url)
        let wrong = RecoveryKey(bytes: Data(repeating: 9, count: 16))
        let reader = try BackupFileReader(url: url)
        try reader.open(recoveryKey: wrong)
        #expect(throws: BackupError.wrongKeyOrDamaged) { _ = try reader.makeIterator().next() }
    }

    @Test("every file is encrypted under its own key: same plaintext, different bytes")
    func filesDiffer() async throws {
        let a = tempURL(), b = tempURL()
        defer { try? FileManager.default.removeItem(at: a); try? FileManager.default.removeItem(at: b) }
        try await write(payload(70_000), to: a)
        try await write(payload(70_000), to: b)
        let da = try Data(contentsOf: a), db = try Data(contentsOf: b)
        #expect(da != db)
        #expect(da.count == db.count)
        // Not a single 16-byte ciphertext block of the body repeats between the two files.
        #expect(da.dropFirst(BackupHeader.encodedLength + 4).prefix(256) != db.dropFirst(BackupHeader.encodedLength + 4).prefix(256))
    }

    @Test("truncation: a missing tail, a missing chunk record, a cut in the middle of a record")
    func truncation() async throws {
        let url = tempURL(); defer { try? FileManager.default.removeItem(at: url) }
        let plain = payload(3 * 65_536 + 10)           // 4 chunks
        try await write(plain, to: url)
        let full = try Data(contentsOf: url)
        let records = chunkRecordRanges(full)
        #expect(records.count == 4)

        for (name, data) in [
            ("last record removed", full.prefix(records[3].lowerBound)),
            ("last record cut", full.prefix(records[3].lowerBound + 20)),
            ("second record cut", full.prefix(records[1].lowerBound + 100)),
            ("header only", full.prefix(BackupHeader.encodedLength)),
        ] {
            let u = tempURL(); defer { try? FileManager.default.removeItem(at: u) }
            try Data(data).write(to: u)
            #expect(throws: (any Error).self, "\(name)") { _ = try readAll(u) }
        }
        // A file shorter than the header is not a backup at all.
        let tiny = tempURL(); defer { try? FileManager.default.removeItem(at: tiny) }
        try full.prefix(50).write(to: tiny)
        #expect(throws: BackupError.notABackup) { _ = try BackupFileReader(url: tiny) }
    }

    @Test("trailing data after the last chunk is rejected")
    func trailing() async throws {
        let url = tempURL(); defer { try? FileManager.default.removeItem(at: url) }
        try await write(payload(70_000), to: url)
        var full = try Data(contentsOf: url)
        full.append(0)
        try full.write(to: url)
        #expect(throws: BackupError.trailingData) { _ = try readAll(url) }
    }

    @Test("reordered and swapped chunks fail authentication")
    func reorder() async throws {
        let url = tempURL(); defer { try? FileManager.default.removeItem(at: url) }
        try await write(payload(3 * 65_536 + 10), to: url)
        let full = try Data(contentsOf: url)
        let r = chunkRecordRanges(full)
        // Swap records 1 and 2 (same length, so the file stays well formed).
        var swapped = Data(full.prefix(r[1].lowerBound))
        swapped.append(full[r[2]]); swapped.append(full[r[1]]); swapped.append(full.suffix(from: r[3].lowerBound))
        let u = tempURL(); defer { try? FileManager.default.removeItem(at: u) }
        try swapped.write(to: u)
        #expect(throws: BackupError.chunkAuthenticationFailed(index: 1)) { _ = try readAll(u) }

        // Swap the first two (chunk 0 failing reads as "wrong key or damaged").
        var swap0 = Data(full.prefix(r[0].lowerBound))
        swap0.append(full[r[1]]); swap0.append(full[r[0]]); swap0.append(full.suffix(from: r[2].lowerBound))
        try swap0.write(to: u)
        #expect(throws: BackupError.wrongKeyOrDamaged) { _ = try readAll(u) }

        // Duplicate a chunk in place of another.
        var dup = Data(full.prefix(r[2].lowerBound))
        dup.append(full[r[1]]); dup.append(full.suffix(from: r[3].lowerBound))
        try dup.write(to: u)
        #expect(throws: BackupError.chunkAuthenticationFailed(index: 2)) { _ = try readAll(u) }
    }

    @Test("a chunk taken from another backup does not fit")
    func splice() async throws {
        let a = tempURL(), b = tempURL(), c = tempURL()
        defer { for u in [a, b, c] { try? FileManager.default.removeItem(at: u) } }
        try await write(payload(3 * 65_536), to: a)
        try await write(payload(3 * 65_536), to: b)
        let fa = try Data(contentsOf: a), fb = try Data(contentsOf: b)
        let ra = chunkRecordRanges(fa), rb = chunkRecordRanges(fb)
        var mixed = Data(fa.prefix(ra[1].lowerBound))
        mixed.append(fb[rb[1]]); mixed.append(fa.suffix(from: ra[2].lowerBound))
        try mixed.write(to: c)
        #expect(throws: BackupError.chunkAuthenticationFailed(index: 1)) { _ = try readAll(c) }
    }

    @Test("a flipped bit anywhere in a chunk, or in the header, is detected")
    func bitFlips() async throws {
        let url = tempURL(); defer { try? FileManager.default.removeItem(at: url) }
        try await write(payload(2 * 65_536 + 3), to: url)
        let full = try Data(contentsOf: url)
        let r = chunkRecordRanges(full)
        let u = tempURL(); defer { try? FileManager.default.removeItem(at: u) }
        // In the ciphertext body of chunk 1, in its tag, and in the header's salt (changes the key).
        for position in [r[1].lowerBound + 4 + 10, r[1].upperBound - 1, 8 + 2 + 2 + 12 + 5, 8 + 2 + 2 + 12 + 32 + 7] {
            var f = full
            f[position] ^= 0x01
            try f.write(to: u)
            #expect(throws: (any Error).self, "bit flip at \(position)") { _ = try readAll(u) }
        }
        // The chunk count and total length are authenticated through the header bytes.
        var f = full
        f[8 + 2 + 2 + 12 + 64 + 4 + 3] ^= 0x01   // chunk_count low byte
        try f.write(to: u)
        #expect(throws: (any Error).self) { _ = try readAll(u) }
    }

    @Test("wrong magic, version and weak or absurd KDF parameters are refused before any key derivation")
    func headerValidation() async throws {
        let url = tempURL(); defer { try? FileManager.default.removeItem(at: url) }
        try await write(payload(10), to: url)
        let full = try Data(contentsOf: url)
        let u = tempURL(); defer { try? FileManager.default.removeItem(at: u) }

        var bad = full; bad[0] = 0x00
        try bad.write(to: u)
        #expect(throws: BackupError.notABackup) { _ = try BackupFileReader(url: u) }

        bad = full; bad[9] = 2   // version low byte
        try bad.write(to: u)
        #expect(throws: BackupError.unsupportedVersion(2)) { _ = try BackupFileReader(url: u) }

        // memory 8 MiB (weaker than the database key)
        bad = full
        bad.replaceSubrange(12..<16, with: Data([0x00, 0x00, 0x20, 0x00]))
        try bad.write(to: u)
        #expect(throws: BackupError.unacceptableKDFParameters) { _ = try BackupFileReader(url: u) }

        // iterations 1
        bad = full
        bad.replaceSubrange(16..<20, with: Data([0, 0, 0, 1]))
        try bad.write(to: u)
        #expect(throws: BackupError.unacceptableKDFParameters) { _ = try BackupFileReader(url: u) }

        // memory 4 GiB (a memory bomb)
        bad = full
        bad.replaceSubrange(12..<16, with: Data([0x00, 0x40, 0x00, 0x00]))
        try bad.write(to: u)
        #expect(throws: BackupError.unacceptableKDFParameters) { _ = try BackupFileReader(url: u) }

        // chunk count that does not match the length
        bad = full
        bad.replaceSubrange(8 + 2 + 2 + 12 + 64 + 4..<8 + 2 + 2 + 12 + 64 + 8, with: Data([0, 0, 0, 9]))
        try bad.write(to: u)
        #expect(throws: BackupError.malformedHeader) { _ = try BackupFileReader(url: u) }
    }

    @Test("the new backups use parameters at least as strong as the database key")
    func parameterStrength() {
        let db = Argon2id.Params.production
        #expect(BackupCrypto.productionParams.memoryKiB >= db.memoryKiB)
        #expect(BackupCrypto.productionParams.timeIterations >= db.timeIterations)
        #expect(BackupCrypto.minimumParams == db)
    }

    @Test("the writer refuses wrong sizes")
    func writerMisuse() throws {
        let url = tempURL(); defer { try? FileManager.default.removeItem(at: url) }
        let w = try BackupFileWriter(url: url, setKey: Self.setKey, setSalt: Self.setSalt, params: Self.params,
                                     totalPlaintextLength: 70_000)
        #expect(throws: BackupError.self) { try w.write(chunk: Data(repeating: 1, count: 100)) }   // first chunk must be full
        w.abort()
    }

    /// Byte ranges of the chunk records (length prefix included).
    private func chunkRecordRanges(_ file: Data) -> [Range<Int>] {
        var ranges: [Range<Int>] = []
        var offset = BackupHeader.encodedLength
        while offset + 4 <= file.count {
            let len = Int(file[offset]) << 24 | Int(file[offset + 1]) << 16 | Int(file[offset + 2]) << 8 | Int(file[offset + 3])
            guard offset + 4 + len <= file.count else { break }
            ranges.append(offset..<(offset + 4 + len))
            offset += 4 + len
        }
        return ranges
    }
}
