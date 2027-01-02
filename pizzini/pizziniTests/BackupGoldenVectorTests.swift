import CryptoKit
import Foundation
import PizziniCryptoCore
import PizziniDB
import Testing
@testable import pizzini

/// Golden vectors for stage 4 of the shared Rust client core (docs/ANDROID.md 3.2): the recovery key, the encrypted backup
/// file, the snapshot stream with every import rule, and the transfer channel with its byte protocol, recorded from the live
/// Swift code in `pizzini/pizzini/Backup/`.
///
/// `client-core/tests/vectors/backup_core.json` is what Swift produces for the inputs below; `client-core/tests/backup_vectors.rs`
/// replays every vector against the Rust code byte for byte. Swift is the specification: when the Rust side disagrees, Rust is
/// wrong unless the case is listed in the replay's `KNOWN_DIVERGENCES` with a reason.
///
/// This test builds the vector set from the live Swift functions and compares it with the committed file. If Swift changes
/// behaviour, the test fails and the file is re-recorded on purpose:
///
///     TEST_RUNNER_PIZZINI_RECORD_VECTORS=1 xcodebuild test ... \
///         -only-testing:pizziniTests/BackupGoldenVectorTests
///
/// The fixed libsignal store blob the snapshot vectors use is `client-core/tests/vectors/backup_device_store.hex` (a fresh
/// store has random keys; the file was written once by `client-core/tests/backup_blob_gen.rs`).
@MainActor
@Suite("Backup: golden vectors for the shared Rust client core, stage 4", .serialized)
struct BackupGoldenVectorTests {
    // MARK: plumbing

    private typealias Obj = [String: Any]

    private static func seq(_ from: Int, _ count: Int) -> Data { Data((0..<count).map { UInt8(truncatingIfNeeded: from + $0) }) }
    /// The same formula the Rust replay uses: `(i * 31 + (i >> 8) + 7) & 0xFF`.
    private static func pattern(_ n: Int) -> Data { Data((0..<n).map { UInt8(truncatingIfNeeded: $0 &* 31 &+ ($0 >> 8) &+ 7) }) }
    private static func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }
    private static func unhex(_ s: String) -> Data {
        var out = Data()
        var i = s.startIndex
        while i < s.endIndex {
            let j = s.index(i, offsetBy: 2)
            out.append(UInt8(s[i..<j], radix: 16)!)
            i = j
        }
        return out
    }
    private static func sha(_ d: Data) -> Data { Data(SHA256.hash(data: d)) }
    private static func vec(_ name: String, _ op: String, _ input: Obj, _ out: Any?) -> Obj {
        ["name": name, "op": op, "in": input, "out": out ?? NSNull()]
    }
    private static func opt<T>(_ x: T?) -> Any { x.map { $0 as Any } ?? NSNull() }
    private static func keyBytes(_ k: SymmetricKey) -> Data { k.withUnsafeBytes { Data($0) } }

    private static var repoRoot: URL {
        URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    }
    private static var vectorFile: URL { repoRoot.appendingPathComponent("client-core/tests/vectors/backup_core.json") }
    private static var blobFile: URL { repoRoot.appendingPathComponent("client-core/tests/vectors/backup_device_store.hex") }
    private static func storeBlob() throws -> Data {
        unhex(try String(contentsOf: blobFile, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines))
    }

    private static func tempDir() throws -> URL {
        let u = FileManager.default.temporaryDirectory.appendingPathComponent("pz-bkv-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: u, withIntermediateDirectories: true)
        return u
    }

    // MARK: error names (the replay maps its own errors to the same strings)

    nonisolated private static func name(_ e: Error) -> String {
        switch e {
        case let b as BackupError:
            switch b {
            case .notABackup: return "notABackup"
            case .unsupportedVersion(let v): return "unsupportedVersion:\(v)"
            case .malformedHeader: return "malformedHeader"
            case .unacceptableKDFParameters: return "unacceptableKDFParameters"
            case .wrongKeyOrDamaged: return "wrongKeyOrDamaged"
            case .chunkAuthenticationFailed(let i): return "chunkAuthenticationFailed:\(i)"
            case .truncated: return "truncated"
            case .trailingData: return "trailingData"
            case .chunkLengthMismatch(let i): return "chunkLengthMismatch:\(i)"
            case .writerMisuse: return "writerMisuse"
            }
        case let s as SnapshotError:
            switch s {
            case .notASnapshot: return "notASnapshot"
            case .newerThanApp(let a, let b): return "newerThanApp:\(a):\(b)"
            case .malformed(let m): return "malformed:\(m)"
            case .hashMismatch: return "hashMismatch"
            case .notEmptyInstall: return "notEmptyInstall"
            case .sourceChanged: return "sourceChanged"
            case .tooLarge: return "tooLarge"
            case .chunkOrderViolation: return "chunkOrderViolation"
            case .storage: return "storage"
            case .notEnoughSpace: return "notEnoughSpace"
            case .listKeyWouldBeRenewed: return "listKeyWouldBeRenewed"
            }
        case let t as TransferError:
            switch t {
            case .handshakeFailed: return "handshakeFailed"
            case .frameAuthenticationFailed: return "frameAuthenticationFailed"
            case .frameTooLarge: return "frameTooLarge"
            case .unexpectedFrame(let b): return "unexpectedFrame:\(b)"
            case .connectionClosed: return "connectionClosed"
            case .malformedFrame: return "malformedFrame"
            case .chunkOutOfOrder: return "chunkOutOfOrder"
            case .countMismatch: return "countMismatch"
            case .hashMismatch: return "hashMismatch"
            case .peerRejected(let r): return "peerRejected:\(r)"
            case .cancelled: return "cancelled"
            case .timedOut: return "timedOut"
            case .notOnLocalNetwork: return "notOnLocalNetwork"
            case .outcomeUnknown: return "outcomeUnknown"
            case .confirmationNotSent: return "confirmationNotSent"
            case .tooManyAttempts: return "tooManyAttempts"
            case .notEnoughSpace: return "notEnoughSpace"
            }
        default: return "other"
        }
    }

    // MARK: recovery key

    private static func recovery(_ v: inout [Obj]) {
        let keys: [Data] = [seq(0, 16), Data(repeating: 0xFF, count: 16), Data(repeating: 0, count: 16), seq(200, 16)]
        for (i, k) in keys.enumerated() {
            let rk = RecoveryKey(bytes: k)
            v.append(vec("recovery_encode_\(i)", "recovery_encode", ["key": hex(k)], ["groups": rk.groups, "display": rk.displayString] as Obj))
        }
        let base = RecoveryKey(bytes: seq(0, 16)).displayString
        let compact = base.replacingOccurrences(of: " ", with: "")
        var swapped = Array(compact); swapped.swapAt(2, 9)
        var changed = Array(compact); changed[5] = changed[5] == "A" ? "B" : "A"
        let inputs: [(String, String)] = [
            ("display", base),
            ("lowercase", base.lowercased()),
            ("hyphens", base.replacingOccurrences(of: " ", with: "-")),
            ("no_separators", compact),
            ("newlines", base.replacingOccurrences(of: " ", with: "\n")),
            ("tabs_and_padding", "  " + base.replacingOccurrences(of: " ", with: "\t") + "  "),
            ("letter_O_for_zero", compact.replacingOccurrences(of: "0", with: "O")),
            ("letter_l_for_one", compact.replacingOccurrences(of: "1", with: "l")),
            ("letter_I_for_one", compact.replacingOccurrences(of: "1", with: "I")),
            ("one_char_changed", String(changed)),
            ("two_chars_swapped", String(swapped)),
            ("too_short", String(compact.dropLast())),
            ("too_long", compact + "0"),
            ("letter_U", "U" + compact.dropFirst()),
            ("non_ascii", "é" + compact.dropFirst()),
            ("short_and_invalid", "ABCU"),
            ("empty", ""),
            ("only_separators", " - \n\t"),
            ("crlf", base.replacingOccurrences(of: " ", with: "\r\n")),
            ("underscore", base.replacingOccurrences(of: " ", with: "_")),
            ("wrong_check_all_zero_payload", String(repeating: "0", count: 32)),
        ]
        for (n, input) in inputs {
            var out: Obj
            switch RecoveryKey.parse(input) {
            case .success(let k): out = ["ok": hex(k.bytes)]
            case .failure(let e): out = ["error": "\(e)"]
            }
            v.append(vec("recovery_parse_\(n)", "recovery_parse", ["text": input], out))
        }
        let rk = RecoveryKey(bytes: seq(0, 16))
        let g = rk.groups
        let confirms: [(Int, String)] = [
            (0, g[0]), (0, g[0].lowercased()), (1, g[1]), (1, g[0]), (7, g[7]), (8, g[7]), (-1, g[0]),
            (2, " " + g[2] + "-"), (3, g[3] + "\n"), (4, g[4].replacingOccurrences(of: "0", with: "O")), (5, ""),
        ]
        for (i, (idx, input)) in confirms.enumerated() {
            v.append(vec("recovery_confirms_\(i)", "recovery_confirms", ["key": hex(seq(0, 16)), "index": idx, "input": input], rk.confirms(group: idx, input: input)))
        }
    }

    // MARK: key derivation and the file crypto

    private static func kdf(_ v: inout [Obj]) throws {
        let rk = RecoveryKey(bytes: seq(0, 16))
        let salt = seq(32, 32)
        for (n, p) in [("minimum", BackupCrypto.minimumParams), ("production", BackupCrypto.productionParams)] {
            let key = try BackupCrypto.deriveSetKey(recoveryKey: rk.bytes, setSalt: salt, params: p)
            let fileSalt = seq(64, 32)
            let fk = BackupCrypto.fileKey(setKey: key, fileSalt: fileSalt)
            v.append(vec("kdf_\(n)", "kdf", [
                "recovery_key": hex(rk.bytes), "set_salt": hex(salt), "file_salt": hex(fileSalt),
                "memory_kib": Int(p.memoryKiB), "iterations": Int(p.timeIterations), "parallelism": Int(p.parallelism),
            ] as Obj, ["set_key": hex(keyBytes(key)), "file_key": hex(keyBytes(fk))] as Obj))
        }
        for i: UInt32 in [0, 1, 255, 65_536, 4_294_967_295] {
            let nonce = try BackupCrypto.nonce(index: i)
            v.append(vec("chunk_nonce_\(i)", "chunk_nonce", ["index": Int(i)], nonce.withUnsafeBytes { hex(Data($0)) }))
        }
    }

    // MARK: backup header and file

    private static let fixedSetKey = seq(100, 32)
    private static let fixedSetSalt = seq(32, 32)
    private static let fixedFileSalt = seq(64, 32)
    private static let fixedCreated: Int = 1_700_000_000

    private static func headerBase(count: UInt32 = 2, total: UInt64 = 100_000) -> Data {
        BackupHeader(
            params: BackupCrypto.minimumParams, setSalt: fixedSetSalt, fileSalt: fixedFileSalt,
            chunkCount: count, totalPlaintextLength: total, createdAtMs: UInt64(fixedCreated) * 1000,
        ).encode()
    }

    private static func headers(_ v: inout [Obj]) {
        let base = headerBase()
        func edit(_ at: Int, _ bytes: [UInt8]) -> [[Any]] { [[at, hex(Data(bytes))]] }
        let cases: [(String, [[Any]], Int?)] = [
            ("ok", [], nil),
            ("bad_magic", edit(0, [0x58]), nil),
            ("version_2", edit(8, [0, 2]), nil),
            ("version_0", edit(8, [0, 0]), nil),
            ("flags_1", edit(10, [0, 1]), nil),
            ("memory_32768", edit(12, [0, 0, 0x80, 0]), nil),
            ("memory_65536", edit(12, [0, 1, 0, 0]), nil),
            ("memory_262144", edit(12, [0, 4, 0, 0]), nil),
            ("memory_262145", edit(12, [0, 4, 0, 1]), nil),
            ("iterations_2", edit(16, [0, 0, 0, 2]), nil),
            ("iterations_10", edit(16, [0, 0, 0, 10]), nil),
            ("iterations_11", edit(16, [0, 0, 0, 11]), nil),
            ("parallelism_0", edit(20, [0, 0, 0, 0]), nil),
            ("parallelism_4", edit(20, [0, 0, 0, 4]), nil),
            ("parallelism_5", edit(20, [0, 0, 0, 5]), nil),
            ("chunk_size_32768", edit(88, [0, 0, 0x80, 0]), nil),
            ("chunk_count_3", edit(92, [0, 0, 0, 3]), nil),
            ("chunk_count_1", edit(92, [0, 0, 0, 1]), nil),
            ("total_0", edit(96, [0, 0, 0, 0, 0, 0, 0, 0]), nil),
            ("total_max", edit(96, [0, 0, 0, 4, 0, 0, 0, 0]), nil),
            ("total_over_max", edit(96, [0, 0, 0, 4, 0, 0, 0, 1]), nil),
            ("length_111", [], 111),
            ("length_113", [], 113),
            ("length_0", [], 0),
        ]
        for (n, edits, length) in cases {
            var d = base
            for e in edits {
                let at = e[0] as! Int
                let bytes = unhex(e[1] as! String)
                d.replaceSubrange(at..<(at + bytes.count), with: bytes)
            }
            if let length { d = length < d.count ? Data(d.prefix(length)) : d + Data(repeating: 0, count: length - d.count) }
            var out: Obj
            do {
                let h = try BackupHeader.decode(d)
                out = ["ok": [
                    "memory_kib": Int(h.params.memoryKiB), "iterations": Int(h.params.timeIterations), "parallelism": Int(h.params.parallelism),
                    "set_salt": hex(h.setSalt), "file_salt": hex(h.fileSalt), "chunk_count": Int(h.chunkCount),
                    "total": Int(h.totalPlaintextLength), "created_at_ms": Int(h.createdAtMs),
                ] as Obj]
            } catch { out = ["error": name(error)] }
            v.append(vec("header_\(n)", "header_decode", ["base": hex(base), "edits": edits, "length": opt(length)] as Obj, out))
        }
    }

    private static func writeBackup(plain: Data, to url: URL, params: Argon2id.Params = BackupCrypto.minimumParams) throws -> Data {
        let w = try BackupFileWriter(
            url: url, setKey: SymmetricKey(data: fixedSetKey), setSalt: fixedSetSalt, params: params,
            totalPlaintextLength: UInt64(plain.count), createdAt: Date(timeIntervalSince1970: Double(fixedCreated)), fixedFileSalt: fixedFileSalt,
        )
        var offset = 0
        while offset < plain.count {
            let n = min(BackupHeader.chunkSize, plain.count - offset)
            try w.write(chunk: plain.subdata(in: offset..<(offset + n)))
            offset += n
        }
        try w.finish()
        return try Data(contentsOf: url)
    }

    private static func readBackup(_ file: Data, setKey: Data = fixedSetKey, dir: URL) -> String {
        let url = dir.appendingPathComponent("read-\(UUID().uuidString).pzbk")
        do {
            try file.write(to: url)
            let r = try BackupFileReader(url: url)
            r.open(setKey: SymmetricKey(data: setKey))
            let it = try r.makeIterator()
            var total = 0
            var digest = SHA256()
            while let c = try it.next() { total += c.count; digest.update(data: c) }
            return "ok:\(total):\(hex(Data(digest.finalize())))"
        } catch { return name(error) }
    }

    private static func backupFiles(_ v: inout [Obj]) throws {
        let dir = try tempDir()
        // A small file, in full.
        let small = pattern(50)
        let smallFile = try writeBackup(plain: small, to: dir.appendingPathComponent("small.pzbk"))
        v.append(vec("backup_file_small", "backup_file", [
            "set_key": hex(fixedSetKey), "set_salt": hex(fixedSetSalt), "file_salt": hex(fixedFileSalt),
            "memory_kib": Int(BackupCrypto.minimumParams.memoryKiB), "iterations": Int(BackupCrypto.minimumParams.timeIterations),
            "parallelism": 1, "created_at_s": fixedCreated, "plain_len": 50,
        ] as Obj, ["file": hex(smallFile)] as Obj))

        // Two chunks, hashes only.
        let big = pattern(100_000)
        let bigFile = try writeBackup(plain: big, to: dir.appendingPathComponent("big.pzbk"))
        let r0len = Int(bigFile.subdata(in: 112..<116).reduce(0) { ($0 << 8) | UInt32($1) })
        let rec0 = bigFile.subdata(in: 116..<(116 + r0len))
        let rec1start = 116 + r0len
        let rec1 = bigFile.subdata(in: (rec1start + 4)..<bigFile.count)
        v.append(vec("backup_file_two_chunks", "backup_file", [
            "set_key": hex(fixedSetKey), "set_salt": hex(fixedSetSalt), "file_salt": hex(fixedFileSalt),
            "memory_kib": Int(BackupCrypto.minimumParams.memoryKiB), "iterations": Int(BackupCrypto.minimumParams.timeIterations),
            "parallelism": 1, "created_at_ms": fixedCreated * 1000, "plain_len": 100_000,
        ] as Obj, [
            "length": bigFile.count, "sha256": hex(sha(bigFile)), "header": hex(bigFile.prefix(112)),
            "record_sha256": [hex(sha(rec0)), hex(sha(rec1))], "record_lengths": [rec0.count, rec1.count],
        ] as Obj))

        // What the reader says about damaged copies of the two chunk file.
        func edited(_ edits: [[Any]], extra: ((inout Data) -> Void)? = nil) -> Data {
            var d = bigFile
            for e in edits {
                let kind = e[0] as! String
                switch kind {
                case "truncate": d = Data(d.prefix(e[1] as! Int))
                case "flip": d[e[1] as! Int] ^= 1
                case "append": d.append(unhex(e[1] as! String))
                case "set":
                    let bytes = unhex(e[2] as! String)
                    d.replaceSubrange((e[1] as! Int)..<((e[1] as! Int) + bytes.count), with: bytes)
                case "swap_records":
                    d = Data(d.prefix(112)) + d.subdata(in: rec1start..<d.count) + d.subdata(in: 112..<rec1start)
                default: fatalError("op \(kind)")
                }
            }
            extra?(&d)
            return d
        }
        let wrongKey = seq(1, 32)
        let readCases: [(String, [[Any]], Data)] = [
            ("clean", [], fixedSetKey),
            ("wrong_key", [], wrongKey),
            ("truncate_to_header", [["truncate", 112]], fixedSetKey),
            ("truncate_in_length", [["truncate", 114]], fixedSetKey),
            ("truncate_in_record0", [["truncate", 200]], fixedSetKey),
            ("truncate_at_record1", [["truncate", rec1start]], fixedSetKey),
            ("truncate_in_record1", [["truncate", rec1start + 100]], fixedSetKey),
            ("append_byte", [["append", "00"]], fixedSetKey),
            ("flip_record0", [["flip", 120]], fixedSetKey),
            ("flip_record0_tag", [["flip", 116 + r0len - 1]], fixedSetKey),
            ("flip_record1", [["flip", rec1start + 4 + 10]], fixedSetKey),
            ("swap_records", [["swap_records"]], fixedSetKey),
            ("flip_header_created", [["flip", 111]], fixedSetKey),
            ("flip_header_set_salt", [["flip", 30]], fixedSetKey),
            ("length_of_record0_15", [["set", 112, "0000000f"]], fixedSetKey),
            ("length_of_record0_too_big", [["set", 112, "00010011"]], fixedSetKey),
            ("length_of_record1_16", [["set", rec1start, "00000010"]], fixedSetKey),
        ]
        for (n, ops, key) in readCases {
            v.append(vec("backup_read_\(n)", "backup_read", ["ops": ops, "set_key": hex(key)] as Obj, readBackup(edited(ops), setKey: key, dir: dir)))
        }

        // The writer's own rules.
        func writerSteps(_ steps: [[Any]], total: Int, setSalt: Data = fixedSetSalt) -> [String] {
            var results: [String] = []
            let url = dir.appendingPathComponent("w-\(UUID().uuidString).pzbk")
            var writer: BackupFileWriter?
            do {
                writer = try BackupFileWriter(
                    url: url, setKey: SymmetricKey(data: fixedSetKey), setSalt: setSalt, params: BackupCrypto.minimumParams,
                    totalPlaintextLength: UInt64(total), createdAt: Date(timeIntervalSince1970: Double(fixedCreated)), fixedFileSalt: fixedFileSalt,
                )
                results.append("init:ok")
            } catch { return ["init:" + name(error)] }
            for s in steps {
                switch s[0] as! String {
                case "chunk":
                    do { try writer!.write(chunk: pattern(s[1] as! Int)); results.append("chunk:ok") } catch { results.append("chunk:" + name(error)) }
                case "finish":
                    do { try writer!.finish(); results.append("finish:ok") } catch { results.append("finish:" + name(error)) }
                default: fatalError()
                }
            }
            writer?.abort()
            return results
        }
        let writerCases: [(String, [[Any]], Int, Data)] = [
            ("exact", [["chunk", 65_536], ["chunk", 34_464], ["finish"]], 100_000, fixedSetSalt),
            ("short_first_chunk", [["chunk", 100]], 100_000, fixedSetSalt),
            ("too_long_chunk", [["chunk", 65_537]], 100_000, fixedSetSalt),
            ("empty_last_chunk", [["chunk", 65_536], ["chunk", 0]], 100_000, fixedSetSalt),
            ("too_many_chunks", [["chunk", 100], ["chunk", 100]], 100, fixedSetSalt),
            ("finish_early", [["chunk", 65_536], ["finish"]], 100_000, fixedSetSalt),
            ("total_zero", [], 0, fixedSetSalt),
            ("short_salt", [], 100, Data(fixedSetSalt.prefix(31))),
            ("last_chunk_short_of_total", [["chunk", 65_536], ["chunk", 100], ["finish"]], 100_000, fixedSetSalt),
        ]
        for (n, steps, total, salt) in writerCases {
            v.append(vec("backup_writer_\(n)", "backup_writer", ["steps": steps, "total": total, "set_salt_len": salt.count] as Obj, writerSteps(steps, total: total, setSalt: salt)))
        }
    }

    // MARK: the fixed database

    private static func bl(_ from: Int, _ n: Int) -> String { "x'" + hex(seq(from, n)) + "'" }

    /// The SQL that builds the fixed database. The replay runs the same statements on a fresh database of its own.
    private static func fixedSQL(settingsHost: String = "host.example", autoLock: String = "weekly", blob: Data) -> [String] {
        let chain = bl(40, 88)
        return [
            "INSERT INTO settings (id, relay_host, onboarding_completed, biometric_lock_enabled, auto_lock_timeout, quicklook_preview_enabled, panic_mode_enabled, qr_block_effective, qr_block_tested_os_version, contacts_before_groups, in_app_haptics_enabled, default_read_receipts_enabled, notifications_muted) VALUES (1, '\(settingsHost)', 1, 1, '\(autoLock)', 1, 0, 1, '26.1', 0, 1, 1, 0);",
            "INSERT INTO device_store (id, blob, updated_at) VALUES (1, x'\(hex(blob))', 1700000000000);",
            "INSERT INTO contacts (id, identity_pub, display_name, session_established, last_message_at, last_seen_at, added_at, last_chain_served_at, ttl_seconds, read_receipts_mode, peer_verify_key, last_bundle_served_at, added_via, verified_at, muted_at, outbound_token_chain) VALUES (\(bl(1, 16)), \(bl(10, 33)), 'Zoë ✓ Ünïcode', 1, 1700000100000, 1700000200000, 1700000000000, 1700000300000, 3600, 'on', \(bl(60, 33)), 1700000400000, 'qr_scan', 1700000500000, NULL, \(chain));",
            "INSERT INTO contacts (id, identity_pub, display_name, session_established, last_message_at, last_seen_at, added_at, last_chain_served_at, ttl_seconds, read_receipts_mode, peer_verify_key, last_bundle_served_at, added_via, verified_at, muted_at, outbound_token_chain) VALUES (\(bl(2, 16)), \(bl(11, 33)), 'Plain', 0, NULL, NULL, 1700000000001, NULL, 0, 'follow_default', NULL, NULL, 'unknown', NULL, 1700000600000, NULL);",
            "INSERT INTO blocked_identities (identity_pub, blocked_at) VALUES (\(bl(77, 33)), 1700000700000);",
            "INSERT INTO groups (id, display_name, created_at, current_epoch, last_op_digest, last_seen_at, last_message_at, my_current_distribution_id, sent_since_rotation, last_rotated_at, my_skdm_recipients, pending_invitation) VALUES (\(bl(20, 16)), 'Group ☕', 1700000000000, 3, \(bl(120, 32)), NULL, 1700000800000, \(bl(30, 16)), 4, 1700000000500, \(bl(10, 66)), 0);",
            "INSERT INTO group_members (group_id, peer_id, display_name, role, joined_at_epoch, status, added_by, current_distribution_id) VALUES (\(bl(20, 16)), \(bl(10, 33)), 'Zoë', 'admin', 0, 'active', NULL, \(bl(31, 16)));",
            "INSERT INTO group_members (group_id, peer_id, display_name, role, joined_at_epoch, status, added_by, current_distribution_id) VALUES (\(bl(20, 16)), \(bl(11, 33)), 'Plain', 'member', 1, 'active', \(bl(10, 33)), NULL);",
            "INSERT INTO group_device_chains (group_id, peer_id, device, distribution_id) VALUES (\(bl(20, 16)), \(bl(10, 33)), 2, \(bl(32, 16)));",
            "INSERT INTO group_pending_ops (group_id, received_at, op_bytes) VALUES (\(bl(20, 16)), 1700000900000, x'aabbcc');",
            "INSERT INTO group_op_digests (group_id, epoch, digest) VALUES (\(bl(20, 16)), 3, \(bl(121, 32)));",
            "INSERT INTO messages (id, contact_id, group_id, side, text, kind, bytes, timestamp, message_id, read_at, sender_peer_id, group_message_id, attachment_id, attachment_filename, attachment_byte_size, attachment_mime, attachment_tier, attachment_sandbox_path, attachment_is_inbound, reply_to, edited_at, deleted_at, ref_id) VALUES (\(bl(50, 16)), \(bl(1, 16)), NULL, 'peer', 'hello there', 'whisper', 11, 1700000100000, \(bl(70, 16)), NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL);",
            "INSERT INTO messages (id, contact_id, group_id, side, text, kind, bytes, timestamp, message_id, read_at, sender_peer_id, group_message_id, attachment_id, attachment_filename, attachment_byte_size, attachment_mime, attachment_tier, attachment_sandbox_path, attachment_is_inbound, reply_to, edited_at, deleted_at, ref_id) VALUES (\(bl(51, 16)), \(bl(1, 16)), NULL, 'me', '', 'attachment', 300, 1700000200000, NULL, 1700000250000, NULL, NULL, \(bl(80, 16)), 'photo.jpg', 300, 'image/jpeg', 'mediaStripAndWarn', 'incoming/abc123/photo.jpg', 1, \(bl(50, 16)), 1700000260000, NULL, NULL);",
            "INSERT INTO messages (id, contact_id, group_id, side, text, kind, bytes, timestamp, message_id, read_at, sender_peer_id, group_message_id, attachment_id, attachment_filename, attachment_byte_size, attachment_mime, attachment_tier, attachment_sandbox_path, attachment_is_inbound, reply_to, edited_at, deleted_at, ref_id) VALUES (\(bl(52, 16)), \(bl(2, 16)), NULL, 'peer', '', 'attachment', 5, 1700000300000, NULL, NULL, NULL, NULL, \(bl(81, 16)), 'x.bin', 5, 'application/octet-stream', 'document', '../escape/x', 1, NULL, NULL, 1700000310000, NULL);",
            "INSERT INTO messages (id, contact_id, group_id, side, text, kind, bytes, timestamp, message_id, read_at, sender_peer_id, group_message_id, attachment_id, attachment_filename, attachment_byte_size, attachment_mime, attachment_tier, attachment_sandbox_path, attachment_is_inbound, reply_to, edited_at, deleted_at, ref_id) VALUES (\(bl(53, 16)), NULL, \(bl(20, 16)), 'peer', 'group hello', 'whisper', 11, 1700000400000, NULL, NULL, \(bl(10, 33)), \(bl(90, 16)), NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, \(bl(53, 16)));",
            "INSERT INTO message_reactions (message_id, reactor, emoji, reacted_at) VALUES (\(bl(50, 16)), \(bl(10, 33)), '👍', 1700000500000);",
            "INSERT INTO outbox (message_id, recipient_peer_id, sealed_ciphertext, token, ttl, sent_at, retries, delivered_at, failed_at, relayed_at, attachment_id, chunk_index, chunk_count, group_message_id, read_at, recipient_device, companions) VALUES (\(bl(95, 16)), \(bl(10, 33)), x'0102030405', x'0a0b', 3600, 1700000600000, 2, NULL, NULL, 1700000610000, NULL, NULL, NULL, NULL, NULL, 1, NULL);",
            "INSERT INTO held_messages (id, scope, kind, text, reply_to, created_at) VALUES (1, \(bl(10, 33)), 0, 'held while the session renews', NULL, 1700000700000);",
            "INSERT INTO device_lists (identity_pub, counter, signed_list, received_at) VALUES (\(bl(10, 33)), 7, x'deadbeef', 1700000800000);",
            "INSERT INTO linked_devices (device_id, name, added_at, is_local) VALUES (1, 'Phone', 1700000000000, 1);",
            "INSERT INTO device_peers (peer_identity, device, session_established, outbound_token_chain, last_chain_served_at, last_bundle_served_at) VALUES (\(bl(10, 33)), 2, 1, \(chain), 1700000100000, 1700000200000);",
            "INSERT INTO device_backlog (id, peer_identity, device, message_id, inner, ttl, created_at) VALUES (1, \(bl(10, 33)), 2, \(bl(96, 16)), x'01', 60, 1700000000000);",
            "INSERT INTO action_tombstones (scope, ref, author, expires_at) VALUES (\(bl(10, 33)), \(bl(97, 16)), \(bl(11, 33)), 1700000500000);",
            "INSERT INTO action_tombstones (scope, ref, author, expires_at) VALUES (\(bl(10, 33)), \(bl(98, 16)), \(bl(11, 33)), 1800000000000);",
            "INSERT INTO action_pending (scope, target, author, kind, text, sent_at, expires_at) VALUES (\(bl(10, 33)), \(bl(97, 16)), \(bl(11, 33)), 1, 'edited', 1700000000000, 1700000500000);",
            "INSERT INTO action_pending (scope, target, author, kind, text, sent_at, expires_at) VALUES (\(bl(10, 33)), \(bl(98, 16)), \(bl(11, 33)), 2, NULL, 1700000000000, 1800000000000);",
            "INSERT INTO meta (key, value) VALUES ('local', x'01');",
            "INSERT INTO session_refresh_log (peer, kind, attempted_at) VALUES (\(bl(10, 33)), 1, 1700000000000);",
        ]
    }

    private static func makeDatabase(sql: [String], in dir: URL, name: String = "db") throws -> Database {
        let db = try Database(path: dir.appendingPathComponent("\(name).sqlite").path, rawKey: Data(repeating: 0x11, count: 32))
        try Migrator.run(on: db)
        for s in sql { try db.execute(s) }
        return db
    }

    private static func attachmentRoot(size: Int, in dir: URL) throws -> URL {
        SealingTestSupport.install()
        let root = dir.appendingPathComponent("att-\(size)", isDirectory: true)
        let f = root.appendingPathComponent("incoming/abc123/photo.jpg")
        try FileManager.default.createDirectory(at: f.deletingLastPathComponent(), withIntermediateDirectories: true)
        // Stored attachments are sealed; the stream still carries the plaintext, so the vectors do not change.
        try SealedFile.write(pattern(size), to: f, root: root, key: SealingTestSupport.key)
        return root
    }

    private static func exportStream(_ db: Database, kind: SnapshotKind, root: URL) async throws -> (chunks: [Data], hash: Data, total: Int) {
        let plan = try SnapshotExporter.plan(db: db, kind: kind, attachmentsRoot: root, now: Date(timeIntervalSince1970: Double(fixedCreated)))
        var chunks: [Data] = []
        let hash = try await plan.produce { chunks.append($0) }
        return (chunks, hash, Int(plan.totalLength))
    }

    private static func join(_ chunks: [Data]) -> Data { chunks.reduce(into: Data()) { $0.append($1) } }

    // MARK: snapshot export

    private static func snapshotExports(_ v: inout [Obj], blob: Data, dir: URL) async throws {
        let db = try makeDatabase(sql: fixedSQL(blob: blob), in: dir)
        let root = try attachmentRoot(size: 300, in: dir)
        let big = try attachmentRoot(size: 150_000, in: dir)
        for kind in [SnapshotKind.transfer, .backup, .linkedDevice] {
            let e = try await exportStream(db, kind: kind, root: root)
            let stream = join(e.chunks)
            v.append(vec("snapshot_export_kind_\(kind.rawValue)", "snapshot_export", [
                "setup_sql": fixedSQL(blob: blob), "kind": Int(kind.rawValue), "now_ms": fixedCreated * 1000,
                "attachment_len": 300,
            ] as Obj, [
                "length": e.total, "chunk_count": e.chunks.count, "hash": hex(e.hash), "stream": hex(stream),
                "exported_device_store": hex(try Session.exportBlob(blob)),
            ] as Obj))
        }
        let e = try await exportStream(db, kind: .transfer, root: big)
        v.append(vec("snapshot_export_large", "snapshot_export", [
            "setup_sql": fixedSQL(blob: blob), "kind": 1, "now_ms": fixedCreated * 1000, "attachment_len": 150_000,
        ] as Obj, [
            "length": e.total, "chunk_count": e.chunks.count, "hash": hex(e.hash), "stream_sha256": hex(sha(join(e.chunks))),
            "chunk_sha256": e.chunks.map { hex(sha($0)) }, "chunk_lengths": e.chunks.map(\.count),
        ] as Obj))
        // A database whose attachment file is missing: the file is simply not included.
        let none = dir.appendingPathComponent("no-attachments", isDirectory: true)
        try FileManager.default.createDirectory(at: none, withIntermediateDirectories: true)
        let m = try await exportStream(db, kind: .backup, root: none)
        v.append(vec("snapshot_export_missing_file", "snapshot_export", [
            "setup_sql": fixedSQL(blob: blob), "kind": 2, "now_ms": fixedCreated * 1000, "attachment_len": 0,
        ] as Obj, ["length": m.total, "chunk_count": m.chunks.count, "hash": hex(m.hash), "stream_sha256": hex(sha(join(m.chunks)))] as Obj))
    }

    // MARK: stream editing for the import rules

    private struct Parts {
        var schema: UInt32
        var kind: UInt8
        var created: UInt64
        var tables: [(name: String, bytes: Data)]
        var files: Data
    }

    private static func parts(_ stream: Data) throws -> Parts {
        var r = ByteReader(stream)
        _ = try r.take(8)
        let schema = try r.u32(), kind = try r.u8(), created = try r.u64(), count = Int(try r.u16())
        var tables: [(String, Data)] = []
        for _ in 0..<count {
            let start = r.offset
            _ = try r.u8()
            let name = String(decoding: try r.take(Int(try r.u16())), as: UTF8.self)
            let cols = Int(try r.u16())
            for _ in 0..<cols { _ = try r.take(Int(try r.u16())) }
            let rows = Int(try r.u32())
            for _ in 0..<rows {
                for _ in 0..<cols {
                    switch try r.u8() {
                    case 0: break
                    case 1, 4: _ = try r.take(8)
                    case 2, 3: _ = try r.take(Int(try r.u32()))
                    default: fatalError("tag")
                    }
                }
            }
            tables.append((name, stream.subdata(in: start..<r.offset)))
        }
        return Parts(schema: schema, kind: kind, created: created, tables: tables, files: stream.subdata(in: r.offset..<(stream.count - SnapshotTrailer.length)))
    }

    private static func assemble(_ p: Parts, count: Int? = nil, files: Data? = nil) -> [Data] {
        var d = SnapshotTrailer.magic
        d.appendBE(p.schema)
        d.append(p.kind)
        d.appendBE(p.created)
        d.appendBE(UInt16(count ?? p.tables.count))
        for t in p.tables { d.append(t.bytes) }
        d.append(files ?? p.files)
        var h = SHA256()
        h.update(data: SnapshotTrailer.domain)
        h.update(data: d)
        d.append(SnapshotTag.trailer)
        d.append(Data(h.finalize()))
        return stride(from: 0, to: d.count, by: BackupHeader.chunkSize).map { d.subdata(in: $0..<min($0 + BackupHeader.chunkSize, d.count)) }
    }

    private static func table(_ name: String, columns: [String], rows: [Data] = [], rowCount: Int? = nil) -> Data {
        var d = Data([SnapshotTag.table])
        d.appendBE(UInt16(name.utf8.count)); d.append(Data(name.utf8))
        d.appendBE(UInt16(columns.count))
        for c in columns { d.appendBE(UInt16(c.utf8.count)); d.append(Data(c.utf8)) }
        d.appendBE(UInt32(rowCount ?? rows.count))
        for r in rows { d.append(r) }
        return d
    }

    private static func blobValue(_ b: Data) -> Data {
        var d = Data([0x03]); d.appendBE(UInt32(b.count)); d.append(b); return d
    }

    private static func filesPart(_ entries: [(String, UInt64, Data)]) -> Data {
        var d = Data([SnapshotTag.files])
        d.appendBE(UInt32(entries.count))
        for (path, size, bytes) in entries {
            d.append(SnapshotTag.file)
            d.appendBE(UInt16(path.utf8.count)); d.append(Data(path.utf8))
            d.appendBE(size)
            d.append(bytes)
        }
        return d
    }

    // MARK: dumping a database

    private static func dump(_ db: Database) throws -> Obj {
        var out: Obj = [:]
        for t in SnapshotRules.tables {
            let info = try db.prepare("SELECT name FROM pragma_table_info('\(t.name)');")
            var cols: [String] = []
            while try info.step() { cols.append(info.columnText(0) ?? "") }
            let s = try db.prepare("SELECT * FROM \(t.name) ORDER BY rowid;")
            var rows: [[Any]] = []
            while try s.step() {
                var row: [Any] = []
                for i in 0..<s.columnCount {
                    switch s.columnKind(i) {
                    case .null: row.append(["n"])
                    case .integer: row.append(["i", Int(s.columnInt64(i))])
                    case .real: row.append(["r", String(s.columnDouble(i).bitPattern)])
                    case .text: row.append(["t", s.columnText(i) ?? ""])
                    case .blob: row.append(["b", hex(s.columnBlob(i) ?? Data())])
                    }
                }
                rows.append(row)
            }
            out[t.name] = ["columns": cols, "rows": rows] as Obj
        }
        return out
    }

    private static func filesOf(_ root: URL) -> [String: String] {
        var out: [String: String] = [:]
        guard let it = FileManager.default.enumerator(at: root, includingPropertiesForKeys: [.isRegularFileKey]) else { return out }
        for case let url as URL in it {
            guard (try? url.resourceValues(forKeys: [.isRegularFileKey]))?.isRegularFile == true else { continue }
            let rel = String(url.path.dropFirst(root.path.count + 1))
            // The import seals the files it places: compare their plaintext.
            out[rel] = hex(sha((try? SealedFile.read(url: url, root: root, key: SealingTestSupport.key)) ?? Data()))
        }
        return out
    }

    // MARK: snapshot import

    private static let freshBlob = Data("fresh install store".utf8)

    private static func importScenario(
        _ name: String, chunks: [Data], nowMs: Int, accept: Bool = false, preloadContact: Bool = false, free: UInt64? = nil, dir: URL,
    ) throws -> Obj {
        SealingTestSupport.install()
        let id = UUID().uuidString
        let target = try Database(path: dir.appendingPathComponent("t-\(id).sqlite").path, rawKey: Data(repeating: 0x22, count: 32))
        try Migrator.run(on: target)
        try target.execute("INSERT INTO settings (id, relay_host, onboarding_completed, biometric_lock_enabled, auto_lock_timeout, quicklook_preview_enabled, panic_mode_enabled, qr_block_effective, qr_block_tested_os_version, contacts_before_groups, in_app_haptics_enabled, default_read_receipts_enabled, notifications_muted) VALUES (1, '', 0, 0, 'fiveMinutes', 0, 0, NULL, NULL, 0, 0, 0, 0);")
        try target.execute("INSERT INTO device_store (id, blob, updated_at) VALUES (1, x'\(hex(freshBlob))', 1);")
        if preloadContact {
            try target.execute("INSERT INTO contacts (id, identity_pub, display_name, session_established, added_at, ttl_seconds) VALUES (\(bl(9, 16)), \(bl(9, 33)), 'Existing', 0, 1, 0);")
        }
        let root = dir.appendingPathComponent("r-\(id)", isDirectory: true)
        let staging = dir.appendingPathComponent("s-\(id)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: staging, withIntermediateDirectories: true)
        let source = MemoryChunkSource(chunks)
        var out: Obj = ["name": name]
        let summary: SnapshotSummary
        do {
            summary = try SnapshotImporter.verify(source)
            out["verify"] = ["ok": ["kind": Int(summary.kind.rawValue), "schema": Int(summary.schemaVersion), "length": Int(summary.totalLength), "chunks": summary.chunkCount, "hash": hex(summary.hash)] as Obj]
        } catch {
            out["verify"] = ["error": Self.name(error)]
            return out
        }
        do {
            try SnapshotImporter.apply(
                source, verified: summary, db: target, attachmentsRoot: root, stagingParent: staging,
                now: Date(timeIntervalSince1970: Double(nowMs) / 1000), availableBytes: { _ in free }, acceptNewListKey: accept,
            )
            out["apply"] = "ok"
            out["dump"] = try dump(target)
            out["files"] = filesOf(root)
        } catch {
            out["apply"] = Self.name(error)
            let s = try target.prepare("SELECT blob FROM device_store;")
            _ = try s.step()
            let c = try target.prepare("SELECT COUNT(*) FROM contacts;")
            _ = try c.step()
            out["after_failure"] = ["device_store": hex(s.columnBlob(0) ?? Data()), "contacts": Int(c.columnInt64(0)), "files": filesOf(root)] as Obj
        }
        out["staging_leftovers"] = (try? FileManager.default.contentsOfDirectory(atPath: staging.path).count) ?? -1
        return out
    }

    private static func snapshotImports(_ v: inout [Obj], blob: Data, dir: URL) async throws {
        let db = try makeDatabase(sql: fixedSQL(blob: blob), in: dir, name: "src")
        let root = try attachmentRoot(size: 300, in: dir)
        let base = try await exportStream(db, kind: .transfer, root: root)
        let backup = try await exportStream(db, kind: .backup, root: root)
        let baseStream = join(base.chunks)
        let p = try parts(baseStream)
        let exportedBlob = try Session.exportBlob(blob)
        let nowMs = 1_700_000_600_000

        func add(_ name: String, _ chunks: [Data], now: Int = nowMs, accept: Bool = false, preload: Bool = false, free: UInt64? = nil, bigChunks: [Int]? = nil, note: String) throws {
            let result = try importScenario(name, chunks: chunks, nowMs: now, accept: accept, preloadContact: preload, free: free, dir: dir)
            v.append(vec("import_\(name)", "snapshot_import", [
                "stream": bigChunks == nil ? hex(join(chunks)) : "", "big_chunks": opt(bigChunks), "now_ms": now, "accept_new_list_key": accept, "preload_contact": preload,
                "free_space": opt(free.map { Int($0) }), "note": note,
            ] as Obj, result))
        }
        func oneChunkPlus(_ stream: Data) -> [Data] { stride(from: 0, to: stream.count, by: BackupHeader.chunkSize).map { stream.subdata(in: $0..<min($0 + BackupHeader.chunkSize, stream.count)) } }

        try add("transfer_normal", base.chunks, note: "everything is imported; rewritten and sanitized values; expired ledger rows dropped")
        try add("backup_normal", backup.chunks, note: "kind 2 imports the same way")
        try add("before_all_expiries", base.chunks, now: 1_700_000_000_000, note: "no ledger row has expired yet")
        try add("after_all_expiries", base.chunks, now: 1_900_000_000_000, note: "every ledger row has expired")
        try add("not_empty_install", base.chunks, preload: true, note: "an install with contacts refuses")
        try add("not_enough_space", base.chunks, free: 0, note: "less free space than twice the stream plus 16 MiB")
        try add("enough_space", base.chunks, free: UInt64(base.total) * 2 + 16 * 1024 * 1024, note: "exactly the required space")
        try add("one_byte_short_of_space", base.chunks, free: UInt64(base.total) * 2 + 16 * 1024 * 1024 - 1, note: "one byte less")

        // Valid settings survive.
        let onion = String(repeating: "a", count: 56) + ".onion"
        let db2 = try makeDatabase(sql: fixedSQL(settingsHost: onion, autoLock: "oneMinute", blob: blob), in: dir, name: "src2")
        let valid = try await exportStream(db2, kind: .transfer, root: root)
        try add("settings_valid", valid.chunks, note: "a canonical onion relay host and a known auto lock timeout are kept")
        let db3 = try makeDatabase(sql: fixedSQL(settingsHost: "  " + onion.uppercased() + " ", autoLock: "immediately", blob: blob), in: dir, name: "src3")
        let upper = try await exportStream(db3, kind: .transfer, root: root)
        try add("settings_untrimmed_uppercase", upper.chunks, note: "an upper case host is not canonical and falls back to the built in relays")

        // Header rules.
        var np = p; np.schema = 7
        try add("newer_schema", assemble(np), note: "schema 7 is newer than the app")
        np = p; np.schema = 4
        let postV4: Set<String> = ["held_messages", "device_lists", "linked_devices", "device_peers", "group_device_chains"]
        np.tables = p.tables.filter { !postV4.contains($0.name) }
        try add("pre_v5_backup", assemble(np), note: "an older schema may lack tables added since")
        np = p; np.schema = 5
        try add("older_schema_all_tables", assemble(np), note: "an older schema with every table imports too")
        np = p; np.tables = p.tables.filter { $0.name != "device_peers" }
        try add("same_schema_missing_table", assemble(np), note: "a snapshot of the app's own schema must carry every table")
        np = p; np.schema = 5
        try add("more_tables_than_known", assemble(np, count: 19), note: "count 19 can only come from a forged stream")
        np = p; np.kind = 9
        try add("unknown_kind", assemble(np), note: "kind byte 9 fails verification")

        // Table rules.
        np = p
        np.tables[3] = ("contactz", table("contactz", columns: ["identity_pub"]))
        try add("unknown_table", assemble(np), note: "a table name the app does not know")
        np = p; np.tables.swapAt(2, 3)
        try add("tables_out_of_order", assemble(np), note: "contacts and blocked_identities swapped")
        np = p; np.tables[3] = np.tables[2]
        try add("duplicate_table", assemble(np), note: "the contacts table twice")
        np = p
        np.tables[3] = ("blocked_identities", table("blocked_identities", columns: ["identity_pub", "nope"]))
        try add("unknown_column", assemble(np), note: "a column the local table does not have")
        np = p
        np.tables[3] = ("blocked_identities", table("blocked_identities", columns: ["identity_pub", "identity_pub"]))
        try add("duplicate_column", assemble(np), note: "the same column twice")
        np = p
        np.tables[3] = ("blocked_identities", table("blocked_identities", columns: []))
        try add("no_columns", assemble(np), note: "zero columns")
        np = p
        np.tables[3] = ("blocked_identities", table("blocked_identities", columns: ["identity_pub", "blocked_at"], rows: [Data([0x03, 0, 0, 0, 1, 0xAA, 0x09])]))
        try add("bad_value_tag", assemble(np), note: "value tag 9")
        np = p
        var huge = Data([0x03]); huge.appendBE(UInt32(32 * 1024 * 1024 + 1))
        np.tables[3] = ("blocked_identities", table("blocked_identities", columns: ["identity_pub", "blocked_at"], rows: [huge]))
        try add("value_length_over_32_mib", assemble(np), note: "a forged length must not allocate")
        np = p
        np.tables[3] = ("blocked_identities", table("blocked_identities", columns: ["identity_pub", "blocked_at"], rows: [blobValue(Data([1])) + Data([0x01, 0, 0, 0, 0, 0, 0, 0, 5]), blobValue(Data([1])) + Data([0x01, 0, 0, 0, 0, 0, 0, 0, 6])]))
        try add("duplicate_primary_key", assemble(np), note: "the database refuses the second row: everything rolls back")

        // Files section.
        func fileCase(_ n: String, _ entries: [(String, UInt64, Data)], note: String) throws {
            try add(n, assemble(p, files: filesPart(entries)), note: note)
        }
        try fileCase("file_path_dotdot", [("incoming/../x", 1, Data([1]))], note: "a path with a dot dot component")
        try fileCase("file_path_two_components", [("incoming/x", 1, Data([1]))], note: "two components")
        try fileCase("file_path_wrong_root", [("other/a/b", 1, Data([1]))], note: "the first component must be incoming or outgoing")
        try fileCase("file_path_backslash", [("incoming/a\\b/c", 1, Data([1]))], note: "a backslash")
        try fileCase("file_path_duplicate", [("incoming/a/b", 1, Data([1])), ("incoming/a/b", 1, Data([2]))], note: "the same path twice")
        try fileCase("file_two_files", [("incoming/a/b", 3, Data([1, 2, 3])), ("outgoing/c/d", 2, Data([4, 5]))], note: "two valid files")
        try fileCase("file_size_over_total", [("incoming/a/b", UInt64(1) << 40, Data())], note: "the announced size is larger than the whole stream")
        try fileCase("file_size_over_limit", [("incoming/a/b", 512 * 1024 * 1024 + 1, Data())], note: "one file over 512 MiB")
        try fileCase("file_truncated", [("incoming/a/b", 10, Data([1, 2, 3]))], note: "fewer bytes than announced")

        // The libsignal store: a version below 5 has no list key.
        var oldBlob = exportedBlob
        oldBlob[0] = 4
        var mutated = baseStream
        if let r = mutated.range(of: exportedBlob) { mutated.replaceSubrange(r, with: oldBlob) }
        let oldChunks = oneChunkPlus(Data(mutated.prefix(mutated.count - SnapshotTrailer.length)))
        var op = try parts(join(oldChunks) + Data(repeating: 0, count: SnapshotTrailer.length))
        op.schema = p.schema
        try add("list_key_would_be_renewed", assemble(op), note: "a store blob of version 4 cannot bring back the list key")
        try add("list_key_accepted", assemble(op), accept: true, note: "the user said yes")

        // Verification (pass 1) alone.
        var flipped = baseStream; flipped[100] ^= 1
        try add("verify_flipped_byte", oneChunkPlus(flipped), note: "a changed byte fails the hash")
        try add("verify_truncated_trailer", oneChunkPlus(Data(baseStream.dropLast())), note: "one byte missing at the end")
        try add("verify_extra_byte", oneChunkPlus(baseStream + Data([0])), note: "one byte too many")
        try add("verify_garbage", [Data(repeating: 0x5A, count: 100)], note: "not a snapshot")
        try add("verify_empty", [], note: "no chunks at all")
        try add("verify_short", [Data("PZSNAP01".utf8)], note: "only the magic")
        let bigRoot = try attachmentRoot(size: 150_000, in: dir)
        let bigExport = try await exportStream(db, kind: .transfer, root: bigRoot)
        try add("big_normal", bigExport.chunks, bigChunks: [0, 1, 2], note: "three chunks and a 150,000 byte attachment")
        try add("verify_dropped_middle_chunk", [bigExport.chunks[0], bigExport.chunks[2]], bigChunks: [0, 2], note: "a chunk missing in the middle")
        try add("verify_swapped_chunks", [bigExport.chunks[1], bigExport.chunks[0], bigExport.chunks[2]], bigChunks: [1, 0, 2], note: "two chunks swapped")
        try add("verify_dropped_last_chunk", Array(bigExport.chunks.dropLast()), bigChunks: [0, 1], note: "the trailer is gone")
    }

    // MARK: the transfer channel

    private static let staticPrivate = Data(repeating: 0x41, count: 32)
    private static let initiatorEphemeral = Data(repeating: 0x42, count: 32)
    private static let responderEphemeral = Data(repeating: 0x43, count: 32)
    private static let code = seq(1, 32)
    private static let serviceName = "pz-0123456789abcdef"

    private final class Recorder: @unchecked Sendable {
        var sent: [Data] = []
        func add(_ d: Data) { sent.append(d) }
    }

    private static func fixedChannels(
        recordOld: Recorder? = nil, recordNew: Recorder? = nil, code newCode: Data = code,
    ) async throws -> (old: TransferSecureChannel, new: TransferSecureChannel, oldT: PipeTransport, newT: PipeTransport) {
        let priv = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: staticPrivate)
        let (oldT, newT) = PipeTransport.pair()
        if let r = recordOld { oldT.onSend = { _, d in r.add(d); return [d] } }
        if let r = recordNew { newT.onSend = { _, d in r.add(d); return [d] } }
        let ephR = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: responderEphemeral)
        let ephI = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: initiatorEphemeral)
        async let n = TransferSecureChannel.respond(over: newT, staticKey: priv, code: newCode, serviceName: serviceName, ephemeral: ephR)
        let o = try await TransferSecureChannel.initiate(
            over: oldT, responderStatic: priv.publicKey.rawRepresentation, code: code, serviceName: serviceName, ephemeral: ephI,
        )
        return (o, try await n, oldT, newT)
    }

    private static func frameJSON(_ f: TransferFrame) -> Obj {
        switch f {
        case .begin(let c, let t, let k): return ["type": "begin", "count": Int(c), "total": Int(t), "kind": Int(k)]
        case .chunk(let i, let d): return ["type": "chunk", "index": Int(i), "len": d.count, "sha256": hex(sha(d))]
        case .end(let h): return ["type": "end", "hash": hex(h)]
        case .ready: return ["type": "ready"]
        case .confirmed(let h): return ["type": "confirmed", "hash": hex(h)]
        case .rejected(let r): return ["type": "rejected", "reason": Int(r)]
        case .abort: return ["type": "abort"]
        }
    }

    private static func noiseVectors(_ v: inout [Obj]) async throws {
        let priv = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: staticPrivate)
        let ro = Recorder(), rn = Recorder()
        let ch = try await fixedChannels(recordOld: ro, recordNew: rn)
        v.append(vec("noise_handshake", "noise_handshake", [
            "static_private": hex(staticPrivate), "initiator_ephemeral": hex(initiatorEphemeral), "responder_ephemeral": hex(responderEphemeral),
            "code": hex(code), "service_name": serviceName,
        ] as Obj, [
            "static_public": hex(priv.publicKey.rawRepresentation),
            "prologue": hex(NoiseNKpsk0.prologue(serviceName: serviceName, code: code)),
            "message1": hex(ro.sent[0]), "message2": hex(rn.sent[0]),
            "check_number_old": ch.old.checkNumber, "check_number_new": ch.new.checkNumber,
        ] as Obj))

        // Frames in both directions, sealed with the counters of the established channel.
        let hash = sha(Data("stream".utf8))
        let steps: [(String, TransferFrame)] = [
            ("new", .ready), ("old", .begin(chunkCount: 3, totalLength: 150_000, kind: 1)),
            ("old", .chunk(index: 0, data: pattern(65_536))), ("old", .chunk(index: 2, data: pattern(10))),
            ("old", .end(hash: hash)), ("new", .confirmed(hash: hash)), ("new", .rejected(reason: 4)), ("new", .abort), ("old", .abort),
            ("old", .begin(chunkCount: 1, totalLength: 1, kind: 3)),
        ]
        var wire: [Obj] = []
        for (who, frame) in steps {
            let rec = who == "old" ? ro : rn
            let before = rec.sent.count
            if who == "old" {
                try await ch.old.send(frame)
                _ = try await ch.new.receive()
            } else {
                try await ch.new.send(frame)
                _ = try await ch.old.receive()
            }
            let bytes = rec.sent[before]
            wire.append(["from": who, "frame": frameJSON(frame), "plain": frame.encode().count <= 100 ? hex(frame.encode()) : "", "wire_len": bytes.count,
                         "wire": bytes.count <= 200 ? hex(bytes) : "", "wire_sha256": hex(sha(bytes))])
        }
        v.append(vec("noise_frames", "noise_frames", ["chunk_pattern_len": 65_536] as Obj, ["frames": wire] as Obj))

        // Hostile handshakes and wire damage.
        func outcome(_ f: () async throws -> String) async -> String { do { return try await f() } catch { return name(error) } }
        let wrongCode = await outcome {
            let priv = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: staticPrivate)
            let (oldT, newT) = PipeTransport.pair()
            async let n: String = {
                do { _ = try await TransferSecureChannel.respond(over: newT, staticKey: priv, code: seq(9, 32), serviceName: serviceName); return "ok" } catch { return name(error) }
            }()
            let o: String
            do {
                _ = try await TransferSecureChannel.initiate(over: oldT, responderStatic: priv.publicKey.rawRepresentation, code: code, serviceName: serviceName)
                o = "ok"
            } catch { o = name(error) }
            return "old=\(o) new=\(await n)"
        }
        v.append(vec("noise_wrong_code", "noise_hostile", ["case": "wrong_code"] as Obj, wrongCode))
        let wrongService = await outcome {
            let priv = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: staticPrivate)
            let (oldT, newT) = PipeTransport.pair()
            async let n: String = {
                do { _ = try await TransferSecureChannel.respond(over: newT, staticKey: priv, code: code, serviceName: "pz-other-name-0000"); return "ok" } catch { return name(error) }
            }()
            let o: String
            do {
                _ = try await TransferSecureChannel.initiate(over: oldT, responderStatic: priv.publicKey.rawRepresentation, code: code, serviceName: serviceName)
                o = "ok"
            } catch { o = name(error) }
            return "old=\(o) new=\(await n)"
        }
        v.append(vec("noise_wrong_service", "noise_hostile", ["case": "wrong_service"] as Obj, wrongService))
        let wrongKey = await outcome {
            let (oldT, newT) = PipeTransport.pair()
            let other = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(repeating: 0x55, count: 32))
            let priv = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: staticPrivate)
            async let n: String = {
                do { _ = try await TransferSecureChannel.respond(over: newT, staticKey: priv, code: code, serviceName: serviceName); return "ok" } catch { return name(error) }
            }()
            let o: String
            do {
                _ = try await TransferSecureChannel.initiate(over: oldT, responderStatic: other.publicKey.rawRepresentation, code: code, serviceName: serviceName)
                o = "ok"
            } catch { o = name(error) }
            return "old=\(o) new=\(await n)"
        }
        v.append(vec("noise_wrong_static_key", "noise_hostile", ["case": "wrong_static_key"] as Obj, wrongKey))
        // Handshake messages with a wrong length.
        for (n, len) in [("length_47", 47), ("length_257", 257), ("length_0", 0)] {
            let r = await outcome {
                let priv = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: staticPrivate)
                let (oldT, newT) = PipeTransport.pair()
                var hdr = Data(); hdr.appendBE(UInt16(len))
                try await oldT.send(hdr + Data(repeating: 1, count: min(len, 300)))
                _ = try await TransferSecureChannel.respond(over: newT, staticKey: priv, code: code, serviceName: serviceName)
                return "ok"
            }
            v.append(vec("noise_first_message_\(n)", "noise_hostile", ["case": "first_message_length", "length": len] as Obj, r))
        }
        // Damage to a transport frame after the handshake: the receiver's decision.
        let damage: [(String, (inout Data) -> [Data])] = [
            ("flip_last_byte", { d in var m = d; m[m.count - 1] ^= 1; return [m] }),
            ("flip_first_ciphertext_byte", { d in var m = d; m[4] ^= 1; return [m] }),
            ("length_too_big", { d in var m = d; m.replaceSubrange(0..<4, with: [0, 2, 0, 1]); return [m] }),
            ("length_16", { d in var m = d; m.replaceSubrange(0..<4, with: [0, 0, 0, 16]); return [m] }),
            ("length_0", { d in var m = d; m.replaceSubrange(0..<4, with: [0, 0, 0, 0]); return [m] }),
            ("replayed_twice", { d in [d, d] }),
            ("dropped", { _ in [] }),
        ]
        for (n, f) in damage {
            let r = await outcome {
                let ch = try await fixedChannels()
                let pieces = Counter()
                ch.oldT.onSend = { _, d in var x = d; let out = f(&x); pieces.n = out.count; return out }
                try await ch.old.send(.ready)
                ch.oldT.onSend = nil
                // One honest frame behind the damaged one.
                try await ch.old.send(.abort)
                var seen: [String] = []
                for _ in 0..<max(1, pieces.n) {
                    do { seen.append("frame:\(frameJSON(try await ch.new.receive())["type"] as! String)") } catch { seen.append(name(error)) }
                }
                return seen.joined(separator: ",")
            }
            v.append(vec("noise_damage_\(n)", "noise_damage", ["case": n] as Obj, r))
        }
    }

    private static func frameAndQRVectors(_ v: inout [Obj]) {
        let h = sha(Data("x".utf8))
        let cases: [(String, Data)] = [
            ("begin", Data([0x01, 0, 0, 0, 3, 0, 0, 0, 0, 0, 2, 0x49, 0xF0, 1])),
            ("begin_short", Data([0x01, 0, 0, 0, 3])),
            ("begin_long", Data([0x01, 0, 0, 0, 3, 0, 0, 0, 0, 0, 2, 0x49, 0xF0, 1, 9])),
            ("chunk", Data([0x02, 0, 0, 0, 7, 1, 2, 3])),
            ("chunk_empty", Data([0x02, 0, 0, 0, 7])),
            ("chunk_max", Data([0x02, 0, 0, 0, 7]) + Data(repeating: 1, count: 65_536)),
            ("chunk_too_big", Data([0x02, 0, 0, 0, 7]) + Data(repeating: 1, count: 65_537)),
            ("end", Data([0x03]) + h),
            ("end_short", Data([0x03]) + h.prefix(31)),
            ("end_long", Data([0x03]) + h + Data([0])),
            ("ready", Data([0x10])), ("ready_with_body", Data([0x10, 0])),
            ("confirmed", Data([0x11]) + h), ("confirmed_short", Data([0x11, 1])),
            ("rejected", Data([0x12, 4])), ("rejected_empty", Data([0x12])), ("rejected_long", Data([0x12, 4, 4])),
            ("abort", Data([0x1F])), ("abort_with_body", Data([0x1F, 0])),
            ("unknown_type", Data([0x77])), ("empty", Data()), ("type_zero", Data([0x00])),
            ("oversize", Data([0x02, 0, 0, 0, 7]) + Data(repeating: 1, count: 131_072)),
        ]
        for (n, bytes) in cases {
            var out: Obj
            do { out = ["ok": frameJSON(try TransferFrame.decode(bytes))] } catch { out = ["error": name(error)] }
            v.append(vec("frame_decode_\(n)", "frame_decode", ["bytes_len": bytes.count, "bytes": bytes.count <= 200 ? hex(bytes) : "", "bytes_sha256": hex(sha(bytes))] as Obj, out))
        }

        let key = seq(1, 32), code = seq(40, 32), dev = seq(80, 33)
        var qrs: [(String, String)] = []
        qrs.append(("v1", TransferQRPayload(publicKey: key, code: code, serviceName: "pz-0123456789abcdef").encoded()))
        qrs.append(("v2", TransferQRPayload(publicKey: key, code: code, serviceName: "pz-0123456789abcdef", devicePublic: dev).encoded()))
        qrs.append(("v1_min_name", TransferQRPayload(publicKey: key, code: code, serviceName: "abcdefgh").encoded()))
        qrs.append(("v1_max_name", TransferQRPayload(publicKey: key, code: code, serviceName: String(repeating: "a", count: 32)).encoded()))
        let good = TransferQRPayload(publicKey: key, code: code, serviceName: "pz-0123456789abcdef").encoded()
        func raw(_ bytes: Data) -> String { TransferQRPayload.prefix + bytes.base64URLEncoded() }
        let name16 = Data("pz-0123456789abcdef".utf8)
        qrs.append(("name_too_short", raw(Data([1]) + key + code + Data("abcdefg".utf8))))
        qrs.append(("name_too_long", raw(Data([1]) + key + code + Data(String(repeating: "a", count: 33).utf8))))
        qrs.append(("name_with_underscore", raw(Data([1]) + key + code + Data("abcd_efgh".utf8))))
        qrs.append(("name_non_ascii", raw(Data([1]) + key + code + Data("abcdéfgh".utf8))))
        qrs.append(("version_3", raw(Data([3]) + key + code + name16)))
        qrs.append(("version_0", raw(Data([0]) + key + code + name16)))
        qrs.append(("v2_name_too_short_after_device", raw(Data([2]) + key + code + dev + Data("abcdefg".utf8))))
        qrs.append(("v1_with_device_bytes", raw(Data([1]) + key + code + dev + name16)))
        qrs.append(("wrong_prefix", "pizzini-transfer:2:" + good.dropFirst(TransferQRPayload.prefix.count)))
        qrs.append(("no_prefix", String(good.dropFirst(TransferQRPayload.prefix.count))))
        qrs.append(("bad_base64", TransferQRPayload.prefix + "!!!!"))
        qrs.append(("standard_alphabet", TransferQRPayload.prefix + (Data([1]) + key + code + name16).base64EncodedString()))
        qrs.append(("too_short_raw", raw(Data([1]) + key)))
        qrs.append(("empty_payload", TransferQRPayload.prefix))
        for (n, text) in qrs {
            var out: Obj
            do {
                let p = try TransferQRPayload.parse(text)
                out = ["ok": ["public_key": hex(p.publicKey), "code": hex(p.code), "service_name": p.serviceName, "device_public": opt(p.devicePublic.map { hex($0) }), "re_encoded": p.encoded()] as Obj]
            } catch { out = ["error": "\(error)"] }
            v.append(vec("qr_\(n)", "qr_parse", ["text": text] as Obj, out))
        }
    }

    // MARK: the byte protocol with scripted peers

    private struct SnapStream {
        let chunks: [Data]
        let hash: Data
        let total: Int
        let plan: SnapshotPlan
    }

    private final class PeerLog: @unchecked Sendable {
        var frames: [Obj] = []
        func add(_ o: Obj) { frames.append(o) }
    }

    private static func frameFrom(_ spec: Obj, stream: SnapStream) -> TransferFrame {
        func hashValue(_ s: Any?) -> Data {
            switch s as? String {
            case "stream": return stream.hash
            case "zeros": return Data(repeating: 0, count: 32)
            case let h?: return unhex(h)
            default: return stream.hash
            }
        }
        switch spec["type"] as! String {
        case "ready": return .ready
        case "abort": return .abort
        case "begin":
            return .begin(chunkCount: UInt32(spec["count"] as? Int ?? stream.chunks.count), totalLength: UInt64(spec["total"] as? Int ?? stream.total), kind: UInt8(spec["kind"] as? Int ?? 1))
        case "chunk":
            let i = spec["index"] as! Int
            if let from = spec["stream_chunk"] as? Int { return .chunk(index: UInt32(i), data: stream.chunks[from]) }
            if let flip = spec["flip_stream_chunk"] as? Int { var d = stream.chunks[flip]; d[d.count / 2] ^= 1; return .chunk(index: UInt32(i), data: d) }
            return .chunk(index: UInt32(i), data: pattern(spec["len"] as! Int))
        case "end": return .end(hash: hashValue(spec["hash"]))
        case "confirmed": return .confirmed(hash: hashValue(spec["hash"]))
        case "rejected": return .rejected(reason: UInt8(spec["reason"] as! Int))
        default: fatalError("frame spec")
        }
    }

    /// The scripted other side. Every `recv` is recorded, a script that ends keeps the connection open for `linger` seconds so the
    /// subject can finish, then closes it.
    private static func runPeer(_ script: [Obj], channel: TransferSecureChannel, transport: PipeTransport, stream: SnapStream, log: PeerLog) async {
        for op in script {
            switch op["op"] as! String {
            case "recv":
                do { log.add(frameJSON(try await channel.receive())) } catch { log.add(["error": name(error)]) }
            case "recv_until_end":
                while true {
                    do {
                        let f = try await channel.receive()
                        log.add(frameJSON(f))
                        if case .end = f { break }
                        if case .abort = f { break }
                    } catch { log.add(["error": name(error)]); break }
                }
            case "send":
                try? await channel.send(frameFrom(op["frame"] as! Obj, stream: stream))
            case "send_chunks":
                let from = op["from"] as! Int, to = op["to"] as! Int
                for i in from..<to { try? await channel.send(.chunk(index: UInt32(i), data: stream.chunks[i])) }
            case "close":
                channel.close()
            default: fatalError("peer op")
            }
        }
        try? await Task.sleep(nanoseconds: 1_500_000_000)
        channel.close()
    }

    private static func makeStream(blob: Data, dir: URL, attachmentSize: Int) async throws -> SnapStream {
        let db = try makeDatabase(sql: fixedSQL(blob: blob), in: dir, name: "stream-\(attachmentSize)")
        let root = try attachmentRoot(size: attachmentSize, in: dir)
        let plan = try SnapshotExporter.plan(db: db, kind: .transfer, attachmentsRoot: root, now: Date(timeIntervalSince1970: Double(fixedCreated)))
        var chunks: [Data] = []
        let hash = try await plan.produce { chunks.append($0) }
        return SnapStream(chunks: chunks, hash: hash, total: Int(plan.totalLength), plan: plan)
    }

    private final class Counter: @unchecked Sendable { var n = 0; var hash: Data? }

    private static func oldPhoneScenarios(_ v: inout [Obj], small: SnapStream) async throws {
        struct Case { let name: String; let script: [Obj]; let confirmed: String; let beforeEnd: String; let note: String }
        let ready: Obj = ["op": "send", "frame": ["type": "ready"] as Obj]
        let cases: [Case] = [
            .init(name: "happy", script: [ready, ["op": "recv_until_end"], ["op": "send", "frame": ["type": "confirmed", "hash": "stream"] as Obj]], confirmed: "ok", beforeEnd: "ok", note: "READY, the whole stream, CONFIRMED with the same hash"),
            .init(name: "wrong_echoed_hash", script: [ready, ["op": "recv_until_end"], ["op": "send", "frame": ["type": "confirmed", "hash": "zeros"] as Obj]], confirmed: "ok", beforeEnd: "ok", note: "CONFIRMED carries another hash"),
            .init(name: "rejected", script: [ready, ["op": "recv_until_end"], ["op": "send", "frame": ["type": "rejected", "reason": 3] as Obj]], confirmed: "ok", beforeEnd: "ok", note: "REJECTED(3)"),
            .init(name: "abort_answer", script: [ready, ["op": "recv_until_end"], ["op": "send", "frame": ["type": "abort"] as Obj]], confirmed: "ok", beforeEnd: "ok", note: "ABORT instead of CONFIRMED"),
            .init(name: "unexpected_answer", script: [ready, ["op": "recv_until_end"], ["op": "send", "frame": ["type": "ready"] as Obj]], confirmed: "ok", beforeEnd: "ok", note: "READY instead of CONFIRMED"),
            .init(name: "close_after_end", script: [ready, ["op": "recv_until_end"], ["op": "close"]], confirmed: "ok", beforeEnd: "ok", note: "the connection ends after END: outcome unknown"),
            .init(name: "close_before_ready", script: [["op": "close"]], confirmed: "ok", beforeEnd: "ok", note: "no READY at all"),
            .init(name: "abort_before_ready", script: [["op": "send", "frame": ["type": "abort"] as Obj]], confirmed: "ok", beforeEnd: "ok", note: "ABORT instead of READY"),
            .init(name: "begin_instead_of_ready", script: [["op": "send", "frame": ["type": "begin", "count": 1, "total": 1, "kind": 1] as Obj]], confirmed: "ok", beforeEnd: "ok", note: "BEGIN instead of READY"),
            .init(name: "before_end_fails", script: [ready, ["op": "recv_until_end"]], confirmed: "ok", beforeEnd: "throw", note: "the hook before END fails: END is never sent"),
            .init(name: "user_confirmation_fails", script: [ready, ["op": "recv"]], confirmed: "throw", beforeEnd: "ok", note: "the user said no after READY: no BEGIN"),
        ]
        for c in cases {
            let ch = try await fixedChannels()
            let log = PeerLog()
            let counter = Counter()
            let peer = Task { await runPeer(c.script, channel: ch.new, transport: ch.newT, stream: small, log: log) }
            var result: String
            do {
                try await TransferSession.send(
                    plan: small.plan, over: ch.old,
                    userConfirmed: { if c.confirmed == "throw" { throw TransferError.cancelled } },
                    beforeEnd: { h in counter.hash = h; if c.beforeEnd == "throw" { throw TransferError.cancelled } },
                    progress: { _ in counter.n += 1 },
                )
                result = "ok"
            } catch { result = name(error) }
            try? await Task.sleep(nanoseconds: 300_000_000)   // let the peer read what was sent before the line goes dead
            ch.old.close()
            await peer.value
            v.append(vec("session_send_\(c.name)", "session_send", [
                "script": c.script, "user_confirmed": c.confirmed, "before_end": c.beforeEnd, "note": c.note,
            ] as Obj, [
                "result": result, "peer_saw": log.frames, "before_end_hash": opt(counter.hash.map { hex($0) }), "progress_calls": counter.n,
            ] as Obj))
        }

        // The late questions.
        let lateOld: [(String, [Obj])] = [
            ("echo", [["op": "recv"], ["op": "send", "frame": ["type": "confirmed", "hash": "stream"] as Obj]]),
            ("wrong_hash", [["op": "recv"], ["op": "send", "frame": ["type": "confirmed", "hash": "zeros"] as Obj]]),
            ("rejected", [["op": "recv"], ["op": "send", "frame": ["type": "rejected", "reason": 4] as Obj]]),
            ("abort", [["op": "recv"], ["op": "send", "frame": ["type": "abort"] as Obj]]),
            ("other_frame", [["op": "recv"], ["op": "send", "frame": ["type": "ready"] as Obj]]),
            ("closed", [["op": "recv"], ["op": "close"]]),
        ]
        for (n, script) in lateOld {
            let ch = try await fixedChannels()
            let log = PeerLog()
            let peer = Task { await runPeer(script, channel: ch.new, transport: ch.newT, stream: small, log: log) }
            var result: String
            do { try await TransferSession.askForLateConfirmation(over: ch.old, expectedHash: small.hash); result = "ok" } catch { result = name(error) }
            try? await Task.sleep(nanoseconds: 300_000_000)   // let the peer read what was sent before the line goes dead
            ch.old.close()
            await peer.value
            v.append(vec("late_ask_\(n)", "late_ask", ["script": script] as Obj, ["result": result, "peer_saw": log.frames] as Obj))
        }
        let lateNew: [(String, [Obj])] = [
            ("right_hash", [["op": "send", "frame": ["type": "confirmed", "hash": "stream"] as Obj], ["op": "recv"]]),
            ("wrong_hash", [["op": "send", "frame": ["type": "confirmed", "hash": "zeros"] as Obj], ["op": "recv"]]),
            ("other_frame", [["op": "send", "frame": ["type": "ready"] as Obj], ["op": "recv"]]),
            ("abort", [["op": "send", "frame": ["type": "abort"] as Obj], ["op": "recv"]]),
        ]
        for (n, script) in lateNew {
            let ch = try await fixedChannels()
            let log = PeerLog()
            let peer = Task { await runPeer(script, channel: ch.old, transport: ch.oldT, stream: small, log: log) }
            var result: String
            do { try await TransferSession.answerLateConfirmation(over: ch.new, committedHash: small.hash); result = "ok" } catch { result = name(error) }
            try? await Task.sleep(nanoseconds: 300_000_000)
            ch.new.close()
            await peer.value
            v.append(vec("late_answer_\(n)", "late_answer", ["script": script] as Obj, ["result": result, "peer_saw": log.frames] as Obj))
        }
    }

    private static func newPhoneScenarios(_ v: inout [Obj], big: SnapStream) async throws {
        struct Case { let name: String; let script: [Obj]; let apply: String; let space: Int?; let expected: Int?; let note: String }
        let n = big.chunks.count
        func chunkOp(_ i: Int) -> Obj { ["op": "send", "frame": ["type": "chunk", "index": i, "stream_chunk": i] as Obj] }
        let allChunks: Obj = ["op": "send_chunks", "from": 0, "to": n]
        let begin: Obj = ["op": "send", "frame": ["type": "begin"] as Obj]
        let end: Obj = ["op": "send", "frame": ["type": "end", "hash": "stream"] as Obj]
        func beginWith(_ extra: Obj) -> Obj { var f: Obj = ["type": "begin"]; for (k, x) in extra { f[k] = x }; return ["op": "send", "frame": f] }
        let recv: Obj = ["op": "recv"]
        let cases: [Case] = [
            .init(name: "happy", script: [recv, begin, allChunks, end, recv], apply: "ok", space: nil, expected: 1, note: "READY, BEGIN, chunks, END, apply, CONFIRMED"),
            .init(name: "happy_any_kind", script: [recv, begin, allChunks, end, recv], apply: "ok", space: nil, expected: nil, note: "no expected kind accepts the kind the stream carries (a transfer, kind 1)"),
            .init(name: "stream_kind_differs", script: [recv, beginWith(["kind": 2]), allChunks, end, recv], apply: "ok", space: nil, expected: nil, note: "the stream header must carry the announced kind (stream is kind 1, BEGIN says 2)"),
            .init(name: "kind_mismatch", script: [recv, beginWith(["kind": 3]), recv], apply: "ok", space: nil, expected: 1, note: "a transfer expects kind 1"),
            .init(name: "kind_unknown", script: [recv, beginWith(["kind": 9]), recv], apply: "ok", space: nil, expected: nil, note: "kind 9 is no kind"),
            .init(name: "count_one_too_many", script: [recv, beginWith(["count": n + 1]), recv], apply: "ok", space: nil, expected: 1, note: "BEGIN count does not match the length"),
            .init(name: "count_zero", script: [recv, beginWith(["count": 0]), recv], apply: "ok", space: nil, expected: 1, note: "BEGIN count 0"),
            .init(name: "total_zero", script: [recv, beginWith(["total": 0]), recv], apply: "ok", space: nil, expected: 1, note: "BEGIN total 0"),
            .init(name: "total_over_max", script: [recv, beginWith(["total": 17 * 1024 * 1024 * 1024]), recv], apply: "ok", space: nil, expected: 1, note: "BEGIN total 17 GiB"),
            .init(name: "ready_instead_of_begin", script: [recv, ["op": "send", "frame": ["type": "ready"] as Obj], recv], apply: "ok", space: nil, expected: 1, note: "READY instead of BEGIN"),
            .init(name: "chunk_out_of_order", script: [recv, begin, chunkOp(1), recv], apply: "ok", space: nil, expected: 1, note: "chunk 1 first"),
            .init(name: "short_chunk_in_the_middle", script: [recv, begin, ["op": "send", "frame": ["type": "chunk", "index": 0, "len": 100] as Obj], recv], apply: "ok", space: nil, expected: 1, note: "a short chunk that is not the last"),
            .init(name: "end_too_early", script: [recv, begin, chunkOp(0), end, recv], apply: "ok", space: nil, expected: 1, note: "END before the last chunk"),
            .init(name: "abort_after_begin", script: [recv, begin, ["op": "send", "frame": ["type": "abort"] as Obj], recv], apply: "ok", space: nil, expected: 1, note: "the old phone aborts"),
            .init(name: "wrong_end_hash", script: [recv, begin, allChunks, ["op": "send", "frame": ["type": "end", "hash": "zeros"] as Obj], recv], apply: "ok", space: nil, expected: 1, note: "END carries another hash"),
            .init(name: "changed_chunk", script: [recv, begin, ["op": "send_chunks", "from": 0, "to": 1], ["op": "send", "frame": ["type": "chunk", "index": 1, "flip_stream_chunk": 1] as Obj], ["op": "send_chunks", "from": 2, "to": n], end, recv], apply: "ok", space: nil, expected: 1, note: "a flipped byte in chunk 1: the trailer hash no longer matches"),
            .init(name: "apply_not_empty", script: [recv, begin, allChunks, end, recv], apply: "notEmptyInstall", space: nil, expected: 1, note: "the import refuses: REJECTED(4)"),
            .init(name: "apply_newer", script: [recv, begin, allChunks, end, recv], apply: "newerThanApp", space: nil, expected: 1, note: "REJECTED(5)"),
            .init(name: "apply_no_space", script: [recv, begin, allChunks, end, recv], apply: "notEnoughSpace", space: nil, expected: 1, note: "REJECTED(6)"),
            .init(name: "apply_malformed", script: [recv, begin, allChunks, end, recv], apply: "malformed", space: nil, expected: 1, note: "REJECTED(1)"),
            .init(name: "apply_hash", script: [recv, begin, allChunks, end, recv], apply: "hashMismatch", space: nil, expected: 1, note: "REJECTED(1)"),
            .init(name: "apply_storage", script: [recv, begin, allChunks, end, recv], apply: "storage", space: nil, expected: 1, note: "REJECTED(3)"),
            .init(name: "apply_list_key", script: [recv, begin, allChunks, end, recv], apply: "listKeyWouldBeRenewed", space: nil, expected: 1, note: "REJECTED(3)"),
            .init(name: "no_space_for_the_stream", script: [recv, begin, recv], apply: "ok", space: 0, expected: 1, note: "REJECTED(6) before any chunk is stored"),
            .init(name: "space_exactly_enough", script: [recv, begin, allChunks, end, recv], apply: "ok", space: big.total * 2 + 16 * 1024 * 1024, expected: 1, note: "the exact requirement"),
        ]
        for c in cases {
            let ch = try await fixedChannels()
            let log = PeerLog()
            let peer = Task { await runPeer(c.script, channel: ch.old, transport: ch.oldT, stream: big, log: log) }
            let spoolDir = try tempDir()
            let spool = try EncryptedChunkSpool(directory: spoolDir)
            let applied = Counter()
            var result: String
            do {
                try await TransferSession.receive(
                    over: ch.new, spool: spool, progress: { _ in applied.n += 1 }, importing: { },
                    availableSpace: { c.space.map { UInt64($0) } },
                    expectedKind: c.expected.flatMap { SnapshotKind(rawValue: UInt8($0)) },
                    apply: { _, summary in
                        applied.hash = summary.hash
                        switch c.apply {
                        case "ok": break
                        case "notEmptyInstall": throw SnapshotError.notEmptyInstall
                        case "newerThanApp": throw SnapshotError.newerThanApp(snapshot: 7, app: 6)
                        case "notEnoughSpace": throw SnapshotError.notEnoughSpace
                        case "malformed": throw SnapshotError.malformed("x")
                        case "hashMismatch": throw SnapshotError.hashMismatch
                        case "storage": throw SnapshotError.storage("x")
                        case "listKeyWouldBeRenewed": throw SnapshotError.listKeyWouldBeRenewed
                        default: fatalError()
                        }
                    },
                )
                result = "ok"
            } catch { result = name(error) }
            try? await Task.sleep(nanoseconds: 300_000_000)
            ch.new.close()
            await peer.value
            let leftover = (try? FileManager.default.contentsOfDirectory(atPath: spoolDir.path).count) ?? -1
            v.append(vec("session_receive_\(c.name)", "session_receive", [
                "script": c.script, "apply": c.apply, "free_space": opt(c.space), "expected_kind": opt(c.expected), "note": c.note,
            ] as Obj, [
                "result": result, "peer_saw": log.frames, "apply_hash": opt(applied.hash.map { hex($0) }), "spool_files_left": leftover,
            ] as Obj))
        }
    }

    // MARK: failure names, attempt counter

    private static func smallDecisions(_ v: inout [Obj]) {
        let errors: [(String, Error)] = [
            ("cancelled", TransferError.cancelled), ("timedOut", TransferError.timedOut), ("connectionClosed", TransferError.connectionClosed),
            ("peerRejected", TransferError.peerRejected(4)), ("notOnLocalNetwork", TransferError.notOnLocalNetwork),
            ("notEnoughSpace", TransferError.notEnoughSpace), ("tooManyAttempts", TransferError.tooManyAttempts),
            ("handshakeFailed", TransferError.handshakeFailed), ("hashMismatch", TransferError.hashMismatch),
            ("snap_notEmpty", SnapshotError.notEmptyInstall), ("snap_newer", SnapshotError.newerThanApp(snapshot: 7, app: 6)),
            ("snap_space", SnapshotError.notEnoughSpace), ("snap_hash", SnapshotError.hashMismatch),
        ]
        for (n, e) in errors {
            v.append(vec("failure_\(n)", "failure_from", ["error": name(e)] as Obj, "\(TransferFailure.from(e))"))
        }
        var c = FailedAttemptCounter(limit: 3)
        var seq: [Bool] = []
        for _ in 0..<5 { seq.append(c.recordFailure()) }
        v.append(vec("attempt_counter_limit_3", "attempt_counter", ["limit": 3, "calls": 5] as Obj, seq))
        var d = FailedAttemptCounter(limit: 10)
        var seq2: [Bool] = []
        for _ in 0..<11 { seq2.append(d.recordFailure()) }
        v.append(vec("attempt_counter_default", "attempt_counter", ["limit": 10, "calls": 11] as Obj, seq2))
        for (n, x) in [("min", 0), ("one", 1), ("fits", 100), ("big", 150_000)] {
            v.append(vec("required_space_\(n)", "required_space", ["length": x] as Obj, Int(SnapshotImporter.requiredSpace(forSnapshotOf: UInt64(x)))))
        }
    }

    // MARK: the whole set

    private static func build() async throws -> [Obj] {
        var v: [Obj] = []
        let blob = try storeBlob()
        let dir = try tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        recovery(&v)
        try kdf(&v)
        headers(&v)
        try backupFiles(&v)
        try await snapshotExports(&v, blob: blob, dir: dir)
        try await snapshotImports(&v, blob: blob, dir: dir)
        try await noiseVectors(&v)
        frameAndQRVectors(&v)
        let small = try await makeStream(blob: blob, dir: dir, attachmentSize: 300)
        let big = try await makeStream(blob: blob, dir: dir, attachmentSize: 150_000)
        try await oldPhoneScenarios(&v, small: small)
        try await newPhoneScenarios(&v, big: big)
        smallDecisions(&v)
        return v
    }

    private static func render() async throws -> Data {
        let doc: Obj = [
            "format": 1,
            "generator": "pizzini/pizziniTests/BackupGoldenVectorTests.swift",
            "spec": "pizzini/pizzini/Backup/RecoveryKey.swift, BackupFile.swift, Snapshot.swift, TransferChannel.swift, TransferSession.swift, TransferFlows.swift",
            "vectors": try await build(),
        ]
        var data = try JSONSerialization.data(withJSONObject: doc, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
        data.append(0x0A)
        return data
    }

    // MARK: tests

    @Test("the committed vector file is what Swift produces today")
    func committedFileMatchesSwift() async throws {
        let fresh = try await Self.render()
        let record = ProcessInfo.processInfo.environment["PIZZINI_RECORD_VECTORS"] != nil
        if record || !FileManager.default.fileExists(atPath: Self.vectorFile.path) {
            try fresh.write(to: Self.vectorFile)
            // A first recording is not a pass: review the file, commit it, run again.
            #expect(record, "backup_core.json did not exist and was written; review and commit it")
            return
        }
        let committed = try Data(contentsOf: Self.vectorFile)
        #expect(fresh == committed, "backup output changed: re-record with PIZZINI_RECORD_VECTORS=1 and review the diff")
    }
}
