import CryptoKit
import Foundation
import PizziniCryptoCore
import PizziniDB

/// The snapshot: everything another Pizzini install needs to continue as this
/// one (docs/DEVICES-AND-BACKUP.md section 2, docs/PROTOCOL.md 21), as ONE byte
/// stream that is cut into 64 KiB chunks. The same stream is carried by a device
/// transfer (`TransferChannel`) and sealed into a backup file (`BackupFileWriter`).
///
/// ```
/// stream  = header table* files trailer
/// header  = "PZSNAP01" || u32 schema_version || u8 kind || u64 created_at_ms || u16 table_count
/// table   = 0x01 || u16 len || name || u16 column_count || (u16 len || column name)* ||
///           u32 row_count || row*
/// row     = value per column: 0x00 (NULL) | 0x01 i64 | 0x02 u32 len, UTF-8 | 0x03 u32 len, bytes | 0x04 f64 bits
/// files   = 0x03 || u32 file_count || (0x02 || u16 len || relative path || u64 size || bytes)*
/// trailer = 0xFF || SHA-256("pizzini.snapshot.v1" || every byte before the 0xFF)
/// ```
///
/// Tables are copied row by row from the SQLCipher database (so the libsignal
/// store with the identity key and the sessions, contacts, chats, settings and the
/// delivery state travel together), plus the attachment files the chat rows point
/// at. What is NOT in the snapshot: the `meta` table, `session_refresh_log` and
/// `issued_chains` (local bookkeeping; a restored register would register chains
/// at a relay again that were superseded or revoked since), the app passcode, the duress passcode, the Secure
/// Enclave key wrap and the APNs token (all bound to the device), and the
/// delivery-token chain cursors and serve timestamps in `contacts` (written as
/// NULL; the new install gets fresh chains, see `SnapshotRules`).
nonisolated enum SnapshotKind: UInt8, Equatable, Sendable {
    case transfer = 1
    case backup = 2
    /// The provisioning of a new linked device (docs/PROTOCOL.md 21.5).
    case linkedDevice = 3
}

nonisolated enum SnapshotError: Error, Equatable {
    case notASnapshot
    case newerThanApp(snapshot: UInt32, app: UInt32)
    case malformed(String)
    case hashMismatch
    case notEmptyInstall
    case sourceChanged
    case tooLarge
    case chunkOrderViolation
    case storage(String)
    case notEnoughSpace
    /// The backup was made before devices had keys: restoring it cannot bring back the list key
    /// that contacts pinned. Nothing was restored; the user decides (docs/DEVICES-AND-BACKUP.md 3).
    case listKeyWouldBeRenewed
}

/// What is copied, in dependency order, and what is rewritten on the way.
nonisolated enum SnapshotRules {
    enum Override: Equatable {
        case null
        case int(Int64)
    }

    struct Table {
        let name: String
        let overrides: [String: Override]
        /// Imported values that must pass a check before they are stored; a
        /// value that fails is replaced (see `SnapshotRules.sanitizeSettings`).
        var sanitizers: [String: @Sendable (SQLBindable?) -> SQLBindable?] = [:]
        /// A column with a millisecond expiry: rows already expired at import
        /// time are not restored (the action ledger's tombstones and pending actions).
        var expiryColumn: String?
    }

    /// The relay host of an imported snapshot: empty (the built-in relays) or a
    /// canonical v3 onion address, as the app itself requires. Anything else
    /// (a clear-text host, a look-alike, a value from a forged snapshot) falls
    /// back to the built-in relays.
    static func sanitizeRelayHost(_ value: SQLBindable?) -> SQLBindable? {
        guard let s = value as? String else { return "" }
        let trimmed = s.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { return "" }
        return OnionHost.canonical(trimmed) == trimmed ? trimmed : ""
    }

    /// The auto-lock timeout must be one of the known choices.
    static func sanitizeAutoLock(_ value: SQLBindable?) -> SQLBindable? {
        guard let s = value as? String, AutoLockTimeout(rawValue: s) != nil else { return AutoLockTimeout.fiveMinutes.rawValue }
        return s
    }

    /// Upper bound of one text or blob value in a snapshot. The largest real
    /// value is the libsignal store blob (a few MiB); a forged length must not
    /// make the importer allocate gigabytes.
    static let maximumValueLength = 32 * 1024 * 1024

    /// Order matters for foreign keys: parents first. `meta`,
    /// `session_refresh_log` and `issued_chains` are deliberately absent
    /// (`SnapshotTests.everyTableIsEitherCopiedOrExcluded` pins the list).
    static let tables: [Table] = [
        // The new install runs the rest of onboarding (lock choice, notifications)
        // itself: the Face ID flag belongs to the old device's enrolment and the
        // passcode is not transferred.
        // The screenshot self-test cache belongs to the old device and OS: NULL
        // so this phone measures it itself. Relay host and auto-lock are checked.
        Table(
            name: "settings",
            overrides: [
                "biometric_lock_enabled": .int(0), "onboarding_completed": .int(0),
                "qr_block_effective": .null, "qr_block_tested_os_version": .null,
            ],
            sanitizers: ["relay_host": sanitizeRelayHost, "auto_lock_timeout": sanitizeAutoLock],
        ),
        Table(name: "device_store", overrides: [:]),
        // Delivery-token chain cursors are bound to relay state; the serve
        // timestamps would make the new install skip re-shipping chains. NULL
        // them; `ChatStore.performPostImportTasks` ships fresh seeds.
        Table(name: "contacts", overrides: [
            "outbound_token_chain": .null, "last_chain_served_at": .null, "last_bundle_served_at": .null,
        ]),
        Table(name: "blocked_identities", overrides: [:]),
        Table(name: "groups", overrides: [:]),
        Table(name: "group_members", overrides: [:]),
        Table(name: "group_device_chains", overrides: [:]),
        Table(name: "group_pending_ops", overrides: [:]),
        Table(name: "group_op_digests", overrides: [:]),
        Table(name: "messages", overrides: [:]),
        Table(name: "message_reactions", overrides: [:]),
        Table(name: "outbox", overrides: [:]),
        Table(name: "held_messages", overrides: [:]),
        // Linked devices. A device other than 1 of a contact keeps its session
        // but, like device 1 above, loses the relay-bound chain state.
        Table(name: "device_lists", overrides: [:]),
        Table(name: "linked_devices", overrides: [:]),
        Table(name: "device_peers", overrides: [
            "outbound_token_chain": .null, "last_chain_served_at": .null, "last_bundle_served_at": .null,
        ]),
        Table(name: "action_tombstones", overrides: [:], expiryColumn: "expires_at"),
        Table(name: "action_pending", overrides: [:], expiryColumn: "expires_at"),
    ]

    static func table(named name: String) -> Table? { tables.first { $0.name == name } }

    /// An attachment path as stored in `messages.attachment_sandbox_path`:
    /// `incoming|outgoing/<directory>/<file>`, three clean components. Anything
    /// else is refused on import (a snapshot must not be able to point the app
    /// at files outside its sandbox).
    static func isValidAttachmentPath(_ path: String) -> Bool {
        let parts = path.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 3, ["incoming", "outgoing"].contains(parts[0]) else { return false }
        for p in parts where p.isEmpty || p == "." || p == ".." || p.utf8.count > 255 || p.contains("\0") || p.contains("\\") {
            return false
        }
        return true
    }

    static let maximumFileSize: UInt64 = 512 * 1024 * 1024
    static let maximumFiles = 100_000
    static let maximumTotalLength: UInt64 = BackupHeader.maximumTotalLength
}

// MARK: - Chunk sources

nonisolated protocol SnapshotChunkIterator: AnyObject {
    /// The next plaintext chunk, or nil at the end. Throws on any
    /// authentication, ordering or length violation of the underlying carrier.
    func next() throws -> Data?
}

/// Something that can be read from the start more than once: a backup file, or
/// the encrypted spool of a transfer. Verification and application are two passes.
nonisolated protocol SnapshotChunkSource {
    func makeIterator() throws -> SnapshotChunkIterator
}

/// In-memory source, for tests.
nonisolated final class MemoryChunkSource: SnapshotChunkSource {
    let chunks: [Data]
    init(_ chunks: [Data]) { self.chunks = chunks }
    func makeIterator() throws -> SnapshotChunkIterator { It(chunks) }
    private final class It: SnapshotChunkIterator {
        var rest: ArraySlice<Data>
        init(_ c: [Data]) { rest = ArraySlice(c) }
        func next() throws -> Data? { rest.popFirst() }
    }
}

/// Temporary storage for a stream that arrives once (the transfer). Every chunk
/// is sealed with a random key that only lives in memory, so the received
/// snapshot never touches the disk in the clear; the file has complete file
/// protection, is excluded from backups and is removed by `destroy()`.
nonisolated final class EncryptedChunkSpool: SnapshotChunkSource {
    private let url: URL
    private let key = SymmetricKey(size: .bits256)
    private var handle: FileHandle?
    private(set) var count: UInt32 = 0
    private(set) var plaintextLength: UInt64 = 0

    init(directory: URL = FileManager.default.temporaryDirectory) throws {
        url = directory.appendingPathComponent("pizzini-spool-\(UUID().uuidString)", isDirectory: false)
        guard FileManager.default.createFile(
            atPath: url.path, contents: nil,
            attributes: [.protectionKey: FileProtectionType.complete],
        ) else { throw SnapshotError.storage("spool") }
        var u = url
        var v = URLResourceValues()
        v.isExcludedFromBackup = true
        try? u.setResourceValues(v)
        handle = try FileHandle(forWritingTo: url)
    }

    func append(_ chunk: Data) throws {
        guard let handle else { throw SnapshotError.storage("spool closed") }
        let sealed = try ChaChaPoly.seal(chunk, using: key, nonce: BackupCrypto.nonce(index: count))
        var rec = Data()
        rec.appendBE(UInt32(sealed.ciphertext.count + sealed.tag.count))
        rec.append(sealed.ciphertext)
        rec.append(sealed.tag)
        try handle.write(contentsOf: rec)
        count += 1
        plaintextLength += UInt64(chunk.count)
    }

    func makeIterator() throws -> SnapshotChunkIterator {
        try handle?.synchronize()
        return It(url: url, key: key, count: count)
    }

    func destroy() {
        try? handle?.close()
        handle = nil
        try? FileManager.default.removeItem(at: url)
    }

    deinit { destroy() }

    private final class It: SnapshotChunkIterator {
        let h: FileHandle?
        let key: SymmetricKey
        let count: UInt32
        var index: UInt32 = 0
        init(url: URL, key: SymmetricKey, count: UInt32) {
            h = try? FileHandle(forReadingFrom: url); self.key = key; self.count = count
        }
        deinit { try? h?.close() }
        func next() throws -> Data? {
            guard index < count else { return nil }
            guard let h, let lenData = try h.read(upToCount: 4), lenData.count == 4 else { throw SnapshotError.storage("spool truncated") }
            let len = Int(lenData.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self).bigEndian })
            guard len > 16, let rec = try h.read(upToCount: len), rec.count == len else { throw SnapshotError.storage("spool truncated") }
            let box = try ChaChaPoly.SealedBox(
                nonce: BackupCrypto.nonce(index: index),
                ciphertext: rec.prefix(len - 16), tag: rec.suffix(16),
            )
            index += 1
            return try ChaChaPoly.open(box, using: key)
        }
    }
}

// MARK: - Exporter

/// A prepared export: the exact length is known before the first byte is
/// produced (the backup header and the transfer BEGIN frame carry it).
nonisolated struct SnapshotPlan: Sendable {
    fileprivate enum Segment: Sendable {
        case memory(Data)
        case file(url: URL, size: UInt64)
        /// A stored attachment, which is sealed on disk: the stream carries its
        /// plaintext (the stream is itself encrypted), `size` is the plaintext size.
        case sealedFile(url: URL, root: URL, size: UInt64)
    }

    let kind: SnapshotKind
    let totalLength: UInt64
    fileprivate let segments: [Segment]

    var chunkCount: UInt32 {
        UInt32((totalLength + UInt64(BackupHeader.chunkSize) - 1) / UInt64(BackupHeader.chunkSize))
    }

    /// Produce the stream as chunks. Every chunk but the last is exactly
    /// `BackupHeader.chunkSize` bytes. Returns the SHA-256 that the trailer
    /// carries (the "total hash").
    @discardableResult
    func produce(emit: (Data) async throws -> Void) async throws -> Data {
        var hasher = SHA256()
        hasher.update(data: SnapshotTrailer.domain)
        var buffer = Data()
        var produced: UInt64 = 0
        func push(_ bytes: Data) async throws {
            produced += UInt64(bytes.count)
            var offset = bytes.startIndex
            let end = bytes.endIndex
            if !buffer.isEmpty {
                let take = min(BackupHeader.chunkSize - buffer.count, end - offset)
                buffer.append(bytes[offset..<(offset + take)])
                offset += take
                if buffer.count == BackupHeader.chunkSize {
                    try await emit(buffer)
                    buffer = Data()
                }
            }
            while end - offset >= BackupHeader.chunkSize {
                try await emit(Data(bytes[offset..<(offset + BackupHeader.chunkSize)]))
                offset += BackupHeader.chunkSize
            }
            if offset < end { buffer.append(bytes[offset..<end]) }
        }
        for segment in segments {
            switch segment {
            case .memory(let data):
                hasher.update(data: data)
                try await push(data)
            case .file(let url, let size):
                let handle = try FileHandle(forReadingFrom: url)
                defer { try? handle.close() }
                var left = size
                while left > 0 {
                    guard let part = try handle.read(upToCount: Int(min(left, 256 * 1024))), !part.isEmpty else {
                        throw SnapshotError.sourceChanged
                    }
                    left -= UInt64(part.count)
                    hasher.update(data: part)
                    try await push(part)
                }
                // The file must not have grown either: the plan promised `size`.
                if let extra = try handle.read(upToCount: 1), !extra.isEmpty { throw SnapshotError.sourceChanged }
            case .sealedFile(let url, let root, let size):
                let key = try AttachmentVault.shared.key()
                let plain: Data
                do { plain = try SealedFile.read(url: url, root: root, key: key) } catch { throw SnapshotError.sourceChanged }
                guard UInt64(plain.count) == size else { throw SnapshotError.sourceChanged }
                var offset = plain.startIndex
                while offset < plain.endIndex {
                    let part = plain[offset ..< min(offset + 256 * 1024, plain.endIndex)]
                    offset = part.endIndex
                    hasher.update(data: part)
                    try await push(Data(part))
                }
            }
        }
        let digest = Data(hasher.finalize())
        var trailer = Data([SnapshotTag.trailer])
        trailer.append(digest)
        try await push(trailer)
        guard produced == totalLength else { throw SnapshotError.sourceChanged }
        if !buffer.isEmpty { try await emit(buffer) }
        return digest
    }
}

nonisolated enum SnapshotTag {
    static let table: UInt8 = 0x01
    static let file: UInt8 = 0x02
    static let files: UInt8 = 0x03
    static let trailer: UInt8 = 0xFF
}

nonisolated enum SnapshotTrailer {
    static let domain = Data("pizzini.snapshot.v1".utf8)
    static let magic = Data("PZSNAP01".utf8)
    static let length = 1 + 32
}

nonisolated enum SnapshotExporter {
    /// Read the database (one transaction, so the tables agree with each
    /// other) and stat the attachment files. Throws if the database cannot be
    /// read; attachment files that no longer exist are simply not included.
    static func plan(db: Database, kind: SnapshotKind, attachmentsRoot: URL?, now: Date = Date(), provisioning: LinkProvisioning? = nil) throws -> SnapshotPlan {
        var memory = Data()
        var attachmentPaths: [String] = []
        memory.append(SnapshotTrailer.magic)
        memory.appendBE(Schema.currentVersion.asUInt32)
        memory.append(kind.rawValue)
        memory.appendBE(UInt64(now.timeIntervalSince1970 * 1000))
        memory.appendBE(UInt16(SnapshotRules.tables.count))

        try db.transaction { tx in
            for table in SnapshotRules.tables {
                let sql = provisioning?.selectSQL(for: table.name, now: now) ?? "SELECT * FROM \(table.name);"
                let overrides = table.overrides.merging(provisioning?.extraOverrides(for: table.name) ?? [:]) { _, new in new }
                let stmt = try tx.prepare(sql)
                var columns: [String] = []
                var rows = Data()
                var rowCount: UInt32 = 0
                var pathColumn: Int32 = -1
                var first = true
                while try stmt.step() {
                    if first {
                        for i in 0..<stmt.columnCount { columns.append(stmt.columnName(i)) }
                        pathColumn = Int32(columns.firstIndex(of: "attachment_sandbox_path") ?? -1)
                        first = false
                    }
                    for i in 0..<stmt.columnCount {
                        let name = columns[Int(i)]
                        if let o = overrides[name] {
                            switch o {
                            case .null: rows.append(0x00)
                            case .int(let v): rows.append(0x01); rows.appendBE(v)
                            }
                            continue
                        }
                        switch stmt.columnKind(i) {
                        case .null: rows.append(0x00)
                        case .integer: rows.append(0x01); rows.appendBE(stmt.columnInt64(i))
                        case .real: rows.append(0x04); rows.appendBE(stmt.columnDouble(i).bitPattern)
                        case .text:
                            let bytes = Data((stmt.columnText(i) ?? "").utf8)
                            rows.append(0x02); rows.appendBE(UInt32(bytes.count)); rows.append(bytes)
                        case .blob:
                            var bytes = stmt.columnBlob(i) ?? Data()
                            // The libsignal store leaves this device without its own device
                            // key (docs/DEVICES-AND-BACKUP.md section 3): the new install
                            // makes one. The list key stays (a restored primary keeps publishing).
                            if table.name == "device_store", name == "blob" {
                                guard let exported = try? Session.exportBlob(bytes) else { throw SnapshotError.storage("device store export") }
                                bytes = exported
                            }
                            rows.append(0x03); rows.appendBE(UInt32(bytes.count)); rows.append(bytes)
                        }
                    }
                    if pathColumn >= 0, let p = stmt.columnText(pathColumn) { attachmentPaths.append(p) }
                    rowCount += 1
                }
                if first {
                    // No rows: take the column names from the schema.
                    let info = try tx.prepare("SELECT name FROM pragma_table_info('\(table.name)');")
                    while try info.step() { columns.append(info.columnText(0) ?? "") }
                }
                // Rows a provisioning adds itself (in the column order of the table).
                for row in provisioning?.syntheticRows(for: table.name, now: now) ?? [] {
                    guard row.count == columns.count else { throw SnapshotError.malformed("provisioning row shape") }
                    for cell in row {
                        switch cell {
                        case .int(let v): rows.append(0x01); rows.appendBE(v)
                        case .text(let t):
                            let bytes = Data(t.utf8)
                            rows.append(0x02); rows.appendBE(UInt32(bytes.count)); rows.append(bytes)
                        case .blob(let b):
                            rows.append(0x03); rows.appendBE(UInt32(b.count)); rows.append(b)
                        }
                    }
                    rowCount += 1
                }
                memory.append(SnapshotTag.table)
                memory.appendBE(UInt16(table.name.utf8.count)); memory.append(Data(table.name.utf8))
                memory.appendBE(UInt16(columns.count))
                for c in columns { memory.appendBE(UInt16(c.utf8.count)); memory.append(Data(c.utf8)) }
                memory.appendBE(rowCount)
                memory.append(rows)
            }
        }

        // Attachment files the chat rows point at (deduplicated, validated, existing).
        var files: [(rel: String, url: URL, size: UInt64, root: URL)] = []
        var seen = Set<String>()
        if let root = attachmentsRoot {
            for rel in attachmentPaths where SnapshotRules.isValidAttachmentPath(rel) && seen.insert(rel).inserted {
                let url = root.appendingPathComponent(rel, isDirectory: false)
                guard let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
                      (attrs[.type] as? FileAttributeType) == .typeRegular,
                      let size = (attrs[.size] as? NSNumber)?.uint64Value,
                      size <= SnapshotRules.maximumFileSize,
                      // The size the stream carries is the plaintext size. A file
                      // that is not sealed (no magic, too short) is not served.
                      let plainSize = SealedFile.plainSize(of: url)
                else { continue }
                files.append((rel, url, plainSize, root))
                if files.count > SnapshotRules.maximumFiles { throw SnapshotError.tooLarge }
            }
        }

        var segments: [SnapshotPlan.Segment] = []
        var filesHeader = Data([SnapshotTag.files])
        filesHeader.appendBE(UInt32(files.count))
        memory.append(filesHeader)
        var total = UInt64(memory.count)
        segments.append(.memory(memory))
        for f in files {
            var head = Data([SnapshotTag.file])
            head.appendBE(UInt16(f.rel.utf8.count)); head.append(Data(f.rel.utf8))
            head.appendBE(f.size)
            segments.append(.memory(head))
            segments.append(.sealedFile(url: f.url, root: f.root, size: f.size))
            total += UInt64(head.count) + f.size
        }
        total += UInt64(SnapshotTrailer.length)
        guard total <= SnapshotRules.maximumTotalLength else { throw SnapshotError.tooLarge }
        return SnapshotPlan(kind: kind, totalLength: total, segments: segments)
    }
}

// MARK: - Importer

/// Pull-style byte reader over a chunk iterator.
nonisolated final class SnapshotStreamReader {
    private let iterator: SnapshotChunkIterator
    private var buffer = Data()
    private var position = 0
    private(set) var consumed: UInt64 = 0

    init(_ iterator: SnapshotChunkIterator) { self.iterator = iterator }

    private func fill(_ n: Int) throws {
        while buffer.count - position < n {
            guard let next = try iterator.next() else { throw SnapshotError.malformed("stream ends early") }
            if position > 0 { buffer.removeFirst(position); position = 0 }
            buffer.append(next)
        }
    }

    func read(_ n: Int) throws -> Data {
        guard n >= 0 else { throw SnapshotError.malformed("negative length") }
        try fill(n)
        defer { position += n; consumed += UInt64(n) }
        return buffer.subdata(in: (buffer.startIndex + position)..<(buffer.startIndex + position + n))
    }

    func u8() throws -> UInt8 { try read(1)[0] }
    func u16() throws -> UInt16 { try read(2).reduce(0) { ($0 << 8) | UInt16($1) } }
    func u32() throws -> UInt32 { try read(4).reduce(0) { ($0 << 8) | UInt32($1) } }
    func u64() throws -> UInt64 { try read(8).reduce(0) { ($0 << 8) | UInt64($1) } }

    /// True if no byte is left (after the trailer).
    func atEnd() throws -> Bool {
        if buffer.count - position > 0 { return false }
        return try iterator.next() == nil
    }

    /// Copy `count` bytes into `handle` without holding them all in memory.
    func copy(count: UInt64, to handle: FileHandle) throws {
        var left = count
        while left > 0 {
            let n = Int(min(left, 256 * 1024))
            try handle.write(contentsOf: try read(n))
            left -= UInt64(n)
        }
    }
}

nonisolated struct SnapshotSummary: Equatable {
    let kind: SnapshotKind
    let schemaVersion: UInt32
    let createdAt: Date
    let totalLength: UInt64
    let chunkCount: Int
    /// SHA-256 carried by the trailer.
    let hash: Data
}

nonisolated enum SnapshotImporter {
    /// Pass 1: read every chunk, check the stream's shape at both ends and the
    /// total hash. Nothing is written anywhere.
    static func verify(_ source: SnapshotChunkSource) throws -> SnapshotSummary {
        let it = try source.makeIterator()
        var hasher = SHA256()
        hasher.update(data: SnapshotTrailer.domain)
        var tail = Data()
        var header = Data()
        var total: UInt64 = 0
        var chunks = 0
        while let chunk = try it.next() {
            chunks += 1
            total += UInt64(chunk.count)
            guard total <= SnapshotRules.maximumTotalLength else { throw SnapshotError.tooLarge }
            if header.count < 8 + 4 + 1 + 8 + 2 { header.append(chunk.prefix(8 + 4 + 1 + 8 + 2 - header.count)) }
            // Hold back the last `trailer length` bytes: they are the digest itself.
            tail.append(chunk)
            if tail.count > SnapshotTrailer.length {
                let cut = tail.count - SnapshotTrailer.length
                hasher.update(data: tail.prefix(cut))
                tail.removeFirst(cut)
            }
        }
        guard header.count >= 23, header.prefix(8) == SnapshotTrailer.magic else { throw SnapshotError.notASnapshot }
        guard tail.count == SnapshotTrailer.length, tail.first == SnapshotTag.trailer else {
            throw SnapshotError.malformed("missing trailer")
        }
        let digest = Data(hasher.finalize())
        guard digest == tail.suffix(32) else { throw SnapshotError.hashMismatch }
        var r = ByteReader(header)
        _ = try r.take(8)
        let schema = try r.u32()
        guard let kind = SnapshotKind(rawValue: try r.u8()) else { throw SnapshotError.malformed("kind") }
        let created = try r.u64()
        return SnapshotSummary(
            kind: kind, schemaVersion: schema,
            createdAt: Date(timeIntervalSince1970: Double(created) / 1000),
            totalLength: total, chunkCount: chunks, hash: digest,
        )
    }

    /// Pass 2: parse the (already verified) stream and write it into `db` in one
    /// transaction. Attachment files are staged next to `attachmentsRoot`, sealed
    /// into place just before the commit, and removed again on any failure, so
    /// either everything is imported or nothing is.
    ///
    /// The target must be an empty install (no contacts, groups or messages).
    @discardableResult
    /// True if the imported `device_store` row is a store older than device keys.
    private static func deviceStoreLacksListKey(_ db: Database) throws -> Bool {
        let s = try db.prepare("SELECT blob FROM device_store LIMIT 1;")
        guard try s.step(), let blob = s.columnBlob(0) else { return false }
        return Session.blobLacksListKey(blob)
    }

    static func apply(
        _ source: SnapshotChunkSource,
        verified summary: SnapshotSummary,
        db: Database,
        attachmentsRoot: URL,
        stagingParent: URL,
        now: Date = Date(),
        availableBytes: (URL) -> UInt64? = SnapshotImporter.volumeAvailableBytes(at:),
        acceptNewListKey: Bool = false,
        sealingKey: () throws -> SymmetricKey = { try AttachmentVault.shared.key() },
    ) throws -> SnapshotSummary {
        guard summary.schemaVersion <= Schema.currentVersion.asUInt32 else {
            throw SnapshotError.newerThanApp(snapshot: summary.schemaVersion, app: Schema.currentVersion.asUInt32)
        }
        // The import stages every attachment file next to the final folder and
        // then writes the database: it needs about the snapshot's size twice.
        try requireFreeSpace(forSnapshotOf: summary.totalLength, at: stagingParent, availableBytes: availableBytes)
        let reader = SnapshotStreamReader(try source.makeIterator())
        guard try reader.read(8) == SnapshotTrailer.magic else { throw SnapshotError.notASnapshot }
        _ = try reader.u32(); _ = try reader.u8(); _ = try reader.u64()
        let tableCount = Int(try reader.u16())
        // A snapshot written by an older app has fewer tables (every table
        // added since is simply absent and stays empty); one from the same
        // schema must have all of them. More tables than this app knows can
        // only come from a forged stream: its schema version would be newer.
        let sameSchema = summary.schemaVersion == Schema.currentVersion.asUInt32
        guard tableCount <= SnapshotRules.tables.count, !sameSchema || tableCount == SnapshotRules.tables.count else {
            throw SnapshotError.malformed("table count")
        }

        let fm = FileManager.default
        let staging = stagingParent.appendingPathComponent("pizzini-import-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: staging, withIntermediateDirectories: true,
                               attributes: [.protectionKey: FileProtectionType.complete])
        // Application Support is part of a device backup unless excluded; a staging
        // directory left behind by a crash must not travel there.
        var stagingValues = URLResourceValues()
        stagingValues.isExcludedFromBackup = true
        var stagingURL = staging
        try? stagingURL.setResourceValues(stagingValues)
        var movedPaths: [URL] = []
        var committed = false
        defer {
            if !committed { for url in movedPaths { try? fm.removeItem(at: url) } }
            try? fm.removeItem(at: staging)
        }

        do {
            try db.execute("BEGIN IMMEDIATE;")
            do {
                try requireEmptyInstall(db)
                // Remove what a fresh install created (its own settings and identity),
                // children before parents.
                for table in SnapshotRules.tables.reversed() { try db.execute("DELETE FROM \(table.name);") }

                var seenTables = Set<String>()
                var lastIndex = -1
                for _ in 0..<tableCount {
                    guard try reader.u8() == SnapshotTag.table else { throw SnapshotError.malformed("table tag") }
                    let name = String(decoding: try reader.read(Int(try reader.u16())), as: UTF8.self)
                    guard let rule = SnapshotRules.table(named: name), seenTables.insert(name).inserted,
                          let idx = SnapshotRules.tables.firstIndex(where: { $0.name == name }), idx > lastIndex
                    else { throw SnapshotError.malformed("unexpected table") }
                    lastIndex = idx
                    try importTable(rule, from: reader, into: db, now: now)
                }
                // A backup from before device keys has no list key. Restoring it makes a NEW one, and
                // every contact that pinned the old one then ignores this account's lists. That is
                // never done silently: the whole import is rolled back unless the user said yes.
                if !acceptNewListKey, try deviceStoreLacksListKey(db) { throw SnapshotError.listKeyWouldBeRenewed }

                guard try reader.u8() == SnapshotTag.files else { throw SnapshotError.malformed("files tag") }
                let fileCount = Int(try reader.u32())
                guard fileCount <= SnapshotRules.maximumFiles else { throw SnapshotError.tooLarge }
                var staged: [(rel: String, url: URL, size: UInt64)] = []
                var seenPaths = Set<String>()
                var totalFileBytes: UInt64 = 0
                for n in 0..<fileCount {
                    guard try reader.u8() == SnapshotTag.file else { throw SnapshotError.malformed("file tag") }
                    let rel = String(decoding: try reader.read(Int(try reader.u16())), as: UTF8.self)
                    guard SnapshotRules.isValidAttachmentPath(rel), seenPaths.insert(rel).inserted else {
                        throw SnapshotError.malformed("attachment path")
                    }
                    let size = try reader.u64()
                    totalFileBytes += size
                    guard size <= SnapshotRules.maximumFileSize, totalFileBytes <= summary.totalLength else { throw SnapshotError.tooLarge }
                    let url = staging.appendingPathComponent("f\(n)", isDirectory: false)
                    guard fm.createFile(atPath: url.path, contents: nil,
                                        attributes: [.protectionKey: FileProtectionType.complete]) else {
                        throw SnapshotError.storage("staging")
                    }
                    let handle = try FileHandle(forWritingTo: url)
                    do { try reader.copy(count: size, to: handle); try handle.close() } catch { try? handle.close(); throw error }
                    staged.append((rel, url, size))
                }
                // The trailer was verified in pass 1; here only its position matters.
                guard try reader.u8() == SnapshotTag.trailer else { throw SnapshotError.malformed("trailer tag") }
                guard try reader.read(32) == summary.hash else { throw SnapshotError.hashMismatch }
                guard try reader.atEnd() else { throw SnapshotError.malformed("data after trailer") }

                // Seal the files into place; then commit. The staged copy is
                // plaintext (it sits in a folder the start and the wipe clear)
                // and is deleted as soon as its sealed twin is written. A
                // failure here rolls the database back and the `defer` above
                // removes what was placed.
                let key = staged.isEmpty ? nil : try sealingKey()
                for f in staged {
                    let dest = attachmentsRoot.appendingPathComponent(f.rel, isDirectory: false)
                    // A file too big to seal is left out; its row then shows
                    // the file as no longer available, never as plaintext.
                    guard let key, f.size <= UInt64(SealedFile.maxPlainBytes) else {
                        try? fm.removeItem(at: f.url)
                        continue
                    }
                    try fm.createDirectory(at: dest.deletingLastPathComponent(), withIntermediateDirectories: true,
                                           attributes: [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication])
                    try SealedFile.write(try Data(contentsOf: f.url), to: dest, root: attachmentsRoot, key: key)
                    movedPaths.append(dest)
                    try? fm.removeItem(at: f.url)
                }
                // A restored backup holds ratchets the peers have moved past.
                // The order to drop them commits with the data itself, so a
                // launch that dies right after this still does it first.
                if summary.kind == .backup {
                    try RollbackGuard.putMeta(db, RollbackGuard.taskKey, "restore")
                }
                try db.execute("COMMIT;")
                committed = true
            } catch {
                try? db.execute("ROLLBACK;")
                throw error
            }
        } catch let e as SnapshotError {
            throw e
        } catch {
            throw SnapshotError.storage("\(error)")
        }
        return summary
    }

    /// Free bytes for important data at `url`'s volume, or nil when unknown.
    static func volumeAvailableBytes(at url: URL) -> UInt64? {
        let values = try? url.resourceValues(forKeys: [.volumeAvailableCapacityForImportantUsageKey])
        return values?.volumeAvailableCapacityForImportantUsage.map { UInt64(max($0, 0)) }
    }

    /// Room needed for a stream of `length` bytes: the spool or staging copy
    /// plus the final copy, and a margin for the database.
    static func requiredSpace(forSnapshotOf length: UInt64) -> UInt64 {
        length &* 2 &+ 16 * 1024 * 1024
    }

    static func requireFreeSpace(forSnapshotOf length: UInt64, at url: URL, availableBytes: (URL) -> UInt64?) throws {
        // Unknown free space is not a reason to refuse: the import is atomic.
        guard let free = availableBytes(url) else { return }
        guard free >= requiredSpace(forSnapshotOf: length) else { throw SnapshotError.notEnoughSpace }
    }

    private static func requireEmptyInstall(_ db: Database) throws {
        // Everything a snapshot carries except `settings` and `device_store`, which
        // a fresh install writes itself (its own settings and throw-away identity).
        for table in ["contacts", "groups", "messages", "outbox", "blocked_identities", "action_tombstones", "action_pending"] {
            let s = try db.prepare("SELECT COUNT(*) FROM \(table);")
            if try s.step(), s.columnInt64(0) > 0 { throw SnapshotError.notEmptyInstall }
        }
    }

    private static func importTable(_ rule: SnapshotRules.Table, from reader: SnapshotStreamReader, into db: Database, now: Date) throws {
        let colCount = Int(try reader.u16())
        var names: [String] = []
        for _ in 0..<colCount {
            names.append(String(decoding: try reader.read(Int(try reader.u16())), as: UTF8.self))
        }
        // Every column must exist locally; the local table may have more (an older
        // snapshot): those take their defaults.
        let info = try db.prepare("SELECT name FROM pragma_table_info('\(rule.name)');")
        var local = Set<String>()
        while try info.step() { local.insert(info.columnText(0) ?? "") }
        guard !names.isEmpty, names.allSatisfy({ local.contains($0) }), Set(names).count == names.count else {
            throw SnapshotError.malformed("columns of \(rule.name)")
        }
        let quoted = names.map { "\"\($0)\"" }.joined(separator: ", ")
        let marks = Array(repeating: "?", count: names.count).joined(separator: ", ")
        let insert = try db.prepare("INSERT INTO \(rule.name) (\(quoted)) VALUES (\(marks));")
        let rows = Int(try reader.u32())
        let pathColumn = names.firstIndex(of: "attachment_sandbox_path")
        let expiryIndex = rule.expiryColumn.flatMap { names.firstIndex(of: $0) }
        let nowMs = Int64(now.timeIntervalSince1970 * 1000)
        func length() throws -> Int {
            let n = Int(try reader.u32())
            guard n <= SnapshotRules.maximumValueLength else { throw SnapshotError.malformed("value length") }
            return n
        }
        for _ in 0..<rows {
            var values: [SQLBindable?] = []
            values.reserveCapacity(names.count)
            for (i, name) in names.enumerated() {
                let tag = try reader.u8()
                var value: SQLBindable?
                switch tag {
                case 0x00: value = nil
                case 0x01: value = Int64(bitPattern: try reader.u64())
                case 0x02: value = String(decoding: try reader.read(try length()), as: UTF8.self)
                case 0x03: value = try reader.read(try length())
                case 0x04: value = Double(bitPattern: try reader.u64())
                default: throw SnapshotError.malformed("value tag")
                }
                if let o = rule.overrides[name] {
                    switch o {
                    case .null: value = nil
                    case .int(let v): value = v
                    }
                }
                if let check = rule.sanitizers[name] { value = check(value) }
                if i == pathColumn, let s = value as? String, !SnapshotRules.isValidAttachmentPath(s) {
                    value = nil
                }
                values.append(value)
            }
            // Entries that already expired (an old backup's tombstones and
            // pending actions) are not brought back.
            if let e = expiryIndex, let expires = values[e] as? Int64, expires <= nowMs { continue }
            for (i, value) in values.enumerated() { try insert.bind(value, at: Int32(i + 1)) }
            try insert.run()
        }
    }
}

nonisolated extension Int32 {
    var asUInt32: UInt32 { UInt32(bitPattern: self) }
}
