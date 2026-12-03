import CryptoKit
import Foundation
import PizziniCryptoCore

/// The encrypted backup file (docs/DEVICES-AND-BACKUP.md section 2,
/// docs/PROTOCOL.md 21). One file holds one snapshot stream
/// (`SnapshotExporter`), cut into 64 KiB chunks, each sealed on its own.
///
/// ```
/// header (112 bytes, big endian)
///   [8]  magic "PIZZBKUP"
///   u16  version = 1
///   u16  flags   = 0
///   u32  argon2id memory (KiB)    u32 argon2id iterations    u32 argon2id parallelism
///   [32] set_salt     (Argon2id salt; fixed for a backup set, i.e. per recovery key)
///   [32] file_salt    (random per file)
///   u32  chunk_size   = 65536
///   u32  chunk_count
///   u64  total_plaintext_length
///   u64  created_at (unix ms)
/// chunk record, chunk_count times
///   u32  ciphertext_length (= plaintext length + 16)
///   [..] ChaCha20-Poly1305 ciphertext || 16-byte tag
/// end of file
/// ```
///
/// Keys: `set_key = Argon2id(recovery_key, set_salt, params)` (32 bytes) and
/// `file_key = HKDF-SHA256(set_key, salt = file_salt, info = "pizzini.backup.v1.file-key")`.
/// The app keeps `set_key` (not the recovery key) so a later backup needs no
/// typing; the random `file_salt` gives every file its own key, so the chunk
/// nonces (a counter) never repeat under one key.
///
/// Chunk `i`: nonce = 4 zero bytes || u64 `i`; associated data = the 112 header
/// bytes || u32 `i` || u32 `chunk_count`. Because the header (which carries the
/// count and the total length) and the position are authenticated in every
/// chunk, a removed tail, reordered or swapped chunks, chunks spliced from
/// another file and a changed header all fail authentication. Every chunk but
/// the last must carry exactly `chunk_size` bytes; the lengths must add up to
/// `total_plaintext_length`; nothing may follow the last record.
nonisolated struct BackupHeader: Equatable {
    static let magic = Data("PIZZBKUP".utf8)
    static let version: UInt16 = 1
    static let chunkSize = 64 * 1024
    static let encodedLength = 112
    static let saltLength = 32
    static let tagLength = 16
    /// Hard ceiling so a hostile header cannot make a reader allocate or loop
    /// for ever: 16 GiB of plaintext.
    static let maximumTotalLength: UInt64 = 16 * 1024 * 1024 * 1024

    var params: Argon2id.Params
    var setSalt: Data
    var fileSalt: Data
    var chunkCount: UInt32
    var totalPlaintextLength: UInt64
    var createdAtMs: UInt64

    func encode() -> Data {
        var d = Data()
        d.append(Self.magic)
        d.appendBE(Self.version)
        d.appendBE(UInt16(0))
        d.appendBE(params.memoryKiB)
        d.appendBE(params.timeIterations)
        d.appendBE(params.parallelism)
        d.append(setSalt)
        d.append(fileSalt)
        d.appendBE(UInt32(Self.chunkSize))
        d.appendBE(chunkCount)
        d.appendBE(totalPlaintextLength)
        d.appendBE(createdAtMs)
        precondition(d.count == Self.encodedLength)
        return d
    }

    static func decode(_ bytes: Data) throws -> BackupHeader {
        guard bytes.count == encodedLength, bytes.prefix(8) == magic else { throw BackupError.notABackup }
        var r = ByteReader(bytes)
        _ = try r.take(8)
        let version = try r.u16()
        guard version == Self.version else { throw BackupError.unsupportedVersion(version) }
        guard try r.u16() == 0 else { throw BackupError.unsupportedVersion(version) }
        let params = Argon2id.Params(memoryKiB: try r.u32(), timeIterations: try r.u32(), parallelism: try r.u32())
        let setSalt = try r.take(saltLength)
        let fileSalt = try r.take(saltLength)
        guard try r.u32() == UInt32(chunkSize) else { throw BackupError.malformedHeader }
        let count = try r.u32()
        let total = try r.u64()
        let created = try r.u64()
        let header = BackupHeader(
            params: params, setSalt: setSalt, fileSalt: fileSalt,
            chunkCount: count, totalPlaintextLength: total, createdAtMs: created,
        )
        try header.validateShape()
        return header
    }

    /// Length and parameter sanity, applied to every header before any key
    /// derivation: weak parameters are refused (a downgrade would make the
    /// recovery key cheaper to attack), absurd ones too (a memory bomb).
    func validateShape() throws {
        guard params.memoryKiB >= BackupCrypto.minimumParams.memoryKiB,
              params.timeIterations >= BackupCrypto.minimumParams.timeIterations,
              params.parallelism >= 1,
              params.memoryKiB <= BackupCrypto.maximumMemoryKiB,
              params.timeIterations <= 10,
              params.parallelism <= 4
        else { throw BackupError.unacceptableKDFParameters }
        guard totalPlaintextLength >= 1, totalPlaintextLength <= Self.maximumTotalLength else { throw BackupError.malformedHeader }
        let expected = (totalPlaintextLength + UInt64(Self.chunkSize) - 1) / UInt64(Self.chunkSize)
        guard UInt64(chunkCount) == expected else { throw BackupError.malformedHeader }
    }
}

nonisolated enum BackupError: Error, Equatable {
    case notABackup
    case unsupportedVersion(UInt16)
    case malformedHeader
    case unacceptableKDFParameters
    /// Chunk 0 did not authenticate: almost always the wrong recovery key,
    /// otherwise a damaged file.
    case wrongKeyOrDamaged
    /// A later chunk did not authenticate: damaged, reordered, swapped or
    /// spliced from another file.
    case chunkAuthenticationFailed(index: Int)
    case truncated
    case trailingData
    case chunkLengthMismatch(index: Int)
    case writerMisuse
}

nonisolated enum BackupCrypto {
    /// Parameters used for new backups: 128 MiB, 4 iterations. The database key
    /// uses 64 MiB and 3 iterations (`Argon2id.Params.production`); a recovery
    /// key has 128 bits of entropy, so this is margin, not the only defence.
    static let productionParams = Argon2id.Params(memoryKiB: 128 * 1024, timeIterations: 4, parallelism: 1)
    /// Floor a reader accepts: the database key's parameters.
    static let minimumParams = Argon2id.Params.production
    static let maximumMemoryKiB: UInt32 = 256 * 1024

    static func deriveSetKey(recoveryKey: Data, setSalt: Data, params: Argon2id.Params) throws -> SymmetricKey {
        let raw = try Argon2id.derive(passphrase: recoveryKey, salt: setSalt, params: params, outputLength: 32)
        return SymmetricKey(data: raw)
    }

    static func fileKey(setKey: SymmetricKey, fileSalt: Data) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: setKey,
            salt: fileSalt,
            info: Data("pizzini.backup.v1.file-key".utf8),
            outputByteCount: 32,
        )
    }

    static func nonce(index: UInt32) throws -> ChaChaPoly.Nonce {
        var n = Data(count: 4)
        n.appendBE(UInt64(index))
        return try ChaChaPoly.Nonce(data: n)
    }

    static func associatedData(header: Data, index: UInt32, count: UInt32) -> Data {
        var ad = header
        ad.appendBE(index)
        ad.appendBE(count)
        return ad
    }

    static func seal(chunk: Data, index: UInt32, count: UInt32, header: Data, key: SymmetricKey) throws -> Data {
        let box = try ChaChaPoly.seal(chunk, using: key, nonce: nonce(index: index),
                                      authenticating: associatedData(header: header, index: index, count: count))
        return box.ciphertext + box.tag
    }

    static func open(record: Data, index: UInt32, count: UInt32, header: Data, key: SymmetricKey) throws -> Data {
        guard record.count > BackupHeader.tagLength else { throw BackupError.chunkLengthMismatch(index: Int(index)) }
        let ct = record.prefix(record.count - BackupHeader.tagLength)
        let tag = record.suffix(BackupHeader.tagLength)
        let box = try ChaChaPoly.SealedBox(nonce: nonce(index: index), ciphertext: ct, tag: tag)
        return try ChaChaPoly.open(box, using: key, authenticating: associatedData(header: header, index: index, count: count))
    }
}

// MARK: - Writer

/// Streams a backup file. The total plaintext length is needed up front (it is
/// in the authenticated header); `SnapshotExporter.plan` provides it.
nonisolated final class BackupFileWriter {
    private let handle: FileHandle
    private let headerBytes: Data
    private let fileKey: SymmetricKey
    private let count: UInt32
    private let totalLength: UInt64
    private var written: UInt32 = 0
    private var writtenLength: UInt64 = 0
    private var finished = false
    let url: URL

    /// - Parameter setKey: the 32-byte set key (see `BackupKeyStore`).
    /// - Parameter fixedFileSalt: test seam only (the golden vectors): the file salt is random unless given.
    init(url: URL, setKey: SymmetricKey, setSalt: Data, params: Argon2id.Params,
         totalPlaintextLength: UInt64, createdAt: Date = Date(), fixedFileSalt: Data? = nil) throws {
        guard setSalt.count == BackupHeader.saltLength else { throw BackupError.writerMisuse }
        var fileSalt = [UInt8](repeating: 0, count: BackupHeader.saltLength)
        if let fixedFileSalt {
            guard fixedFileSalt.count == BackupHeader.saltLength else { throw BackupError.writerMisuse }
            fileSalt = Array(fixedFileSalt)
        } else {
            guard SecRandomCopyBytes(kSecRandomDefault, fileSalt.count, &fileSalt) == errSecSuccess else { throw BackupError.writerMisuse }
        }
        let chunks = (totalPlaintextLength + UInt64(BackupHeader.chunkSize) - 1) / UInt64(BackupHeader.chunkSize)
        let header = BackupHeader(
            params: params, setSalt: setSalt, fileSalt: Data(fileSalt),
            chunkCount: UInt32(chunks), totalPlaintextLength: totalPlaintextLength,
            createdAtMs: UInt64(createdAt.timeIntervalSince1970 * 1000),
        )
        try header.validateShape()
        self.headerBytes = header.encode()
        self.fileKey = BackupCrypto.fileKey(setKey: setKey, fileSalt: header.fileSalt)
        self.count = header.chunkCount
        self.totalLength = totalPlaintextLength
        self.url = url
        try? FileManager.default.removeItem(at: url)
        guard FileManager.default.createFile(
            atPath: url.path, contents: nil,
            attributes: [.protectionKey: FileProtectionType.complete],
        ) else { throw BackupError.writerMisuse }
        self.handle = try FileHandle(forWritingTo: url)
        try handle.write(contentsOf: headerBytes)
    }

    func write(chunk: Data) throws {
        guard !finished, written < count else { throw BackupError.writerMisuse }
        let isLast = written == count - 1
        guard chunk.count == BackupHeader.chunkSize || (isLast && chunk.count > 0 && chunk.count <= BackupHeader.chunkSize) else {
            throw BackupError.chunkLengthMismatch(index: Int(written))
        }
        let sealed = try BackupCrypto.seal(chunk: chunk, index: written, count: count, header: headerBytes, key: fileKey)
        var record = Data()
        record.appendBE(UInt32(sealed.count))
        record.append(sealed)
        try handle.write(contentsOf: record)
        written += 1
        writtenLength += UInt64(chunk.count)
    }

    func finish() throws {
        guard !finished, written == count, writtenLength == totalLength else { throw BackupError.writerMisuse }
        try handle.synchronize()
        try handle.close()
        finished = true
        var u = url
        var v = URLResourceValues()
        v.isExcludedFromBackup = true
        try? u.setResourceValues(v)
    }

    /// Abandon a half-written file.
    func abort() {
        try? handle.close()
        try? FileManager.default.removeItem(at: url)
    }
}

// MARK: - Reader

/// Reads a backup file back, chunk by chunk, verifying everything. The set key
/// comes from the recovery key (`open(recoveryKey:)`, runs Argon2id) or from a
/// key the app already holds (`open(setKey:)`, used by tests and by checking a
/// backup on the device that made it).
nonisolated final class BackupFileReader: SnapshotChunkSource, @unchecked Sendable {
    let url: URL
    let header: BackupHeader
    private let headerBytes: Data
    private var fileKey: SymmetricKey?

    init(url: URL) throws {
        self.url = url
        let h = try FileHandle(forReadingFrom: url)
        defer { try? h.close() }
        guard let head = try h.read(upToCount: BackupHeader.encodedLength), head.count == BackupHeader.encodedLength else {
            throw BackupError.notABackup
        }
        self.headerBytes = head
        self.header = try BackupHeader.decode(head)
    }

    /// Derive the keys from the recovery key. Costs one Argon2id run.
    func open(recoveryKey: RecoveryKey) throws {
        let setKey = try BackupCrypto.deriveSetKey(recoveryKey: recoveryKey.bytes, setSalt: header.setSalt, params: header.params)
        open(setKey: setKey)
    }

    func open(setKey: SymmetricKey) {
        fileKey = BackupCrypto.fileKey(setKey: setKey, fileSalt: header.fileSalt)
    }

    func makeIterator() throws -> SnapshotChunkIterator {
        guard let fileKey else { throw BackupError.writerMisuse }
        let h = try FileHandle(forReadingFrom: url)
        try h.seek(toOffset: UInt64(BackupHeader.encodedLength))
        return Iterator(handle: h, header: header, headerBytes: headerBytes, key: fileKey)
    }

    private final class Iterator: SnapshotChunkIterator {
        let handle: FileHandle
        let header: BackupHeader
        let headerBytes: Data
        let key: SymmetricKey
        var index: UInt32 = 0
        var total: UInt64 = 0

        init(handle: FileHandle, header: BackupHeader, headerBytes: Data, key: SymmetricKey) {
            self.handle = handle; self.header = header; self.headerBytes = headerBytes; self.key = key
        }

        deinit { try? handle.close() }

        func next() throws -> Data? {
            if index == header.chunkCount {
                // The last record is done: nothing may follow, and the sizes must add up.
                guard try handle.read(upToCount: 1)?.isEmpty ?? true else { throw BackupError.trailingData }
                guard total == header.totalPlaintextLength else { throw BackupError.chunkLengthMismatch(index: Int(index)) }
                return nil
            }
            guard let lenBytes = try handle.read(upToCount: 4), lenBytes.count == 4 else { throw BackupError.truncated }
            let len = Int(lenBytes.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self).bigEndian })
            guard len > BackupHeader.tagLength, len <= BackupHeader.chunkSize + BackupHeader.tagLength else {
                throw BackupError.chunkLengthMismatch(index: Int(index))
            }
            guard let record = try handle.read(upToCount: len), record.count == len else { throw BackupError.truncated }
            let plain: Data
            do {
                plain = try BackupCrypto.open(record: record, index: index, count: header.chunkCount, header: headerBytes, key: key)
            } catch {
                throw index == 0 ? BackupError.wrongKeyOrDamaged : BackupError.chunkAuthenticationFailed(index: Int(index))
            }
            let isLast = index == header.chunkCount - 1
            guard plain.count == BackupHeader.chunkSize || (isLast && plain.count > 0) else {
                throw BackupError.chunkLengthMismatch(index: Int(index))
            }
            index += 1
            total += UInt64(plain.count)
            return plain
        }
    }
}

// MARK: - Byte helpers

nonisolated extension Data {
    mutating func appendBE(_ v: UInt16) { Swift.withUnsafeBytes(of: v.bigEndian) { append(contentsOf: $0) } }
    mutating func appendBE(_ v: UInt32) { Swift.withUnsafeBytes(of: v.bigEndian) { append(contentsOf: $0) } }
    mutating func appendBE(_ v: UInt64) { Swift.withUnsafeBytes(of: v.bigEndian) { append(contentsOf: $0) } }
    mutating func appendBE(_ v: Int64) { appendBE(UInt64(bitPattern: v)) }
}

/// Bounds-checked big-endian reader over `Data`.
nonisolated struct ByteReader {
    private let data: Data
    private(set) var offset = 0

    init(_ data: Data) { self.data = Data(data) }

    var remaining: Int { data.count - offset }

    mutating func take(_ n: Int) throws -> Data {
        guard n >= 0, n <= remaining else { throw BackupError.malformedHeader }
        defer { offset += n }
        return data.subdata(in: (data.startIndex + offset)..<(data.startIndex + offset + n))
    }

    mutating func u8() throws -> UInt8 { try take(1)[0] }
    mutating func u16() throws -> UInt16 { try take(2).reduce(0) { ($0 << 8) | UInt16($1) } }
    mutating func u32() throws -> UInt32 { try take(4).reduce(0) { ($0 << 8) | UInt32($1) } }
    mutating func u64() throws -> UInt64 { try take(8).reduce(0) { ($0 << 8) | UInt64($1) } }
}
