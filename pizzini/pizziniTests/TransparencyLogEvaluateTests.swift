import CryptoKit
import Foundation
import Testing
@testable import pizzini

/// The pure log evaluation (format v2), its verdicts and the outbound
/// rule. The shared vector file is produced by the infra tooling
/// (`scripts/testvectors/make-transparency-vectors.sh`) with throwaway
/// keys; the Rust core, the shell verifier and this suite must return the
/// same code and line for every case.
@Suite("TransparencyLog evaluate")
struct TransparencyLogEvaluateTests {
    private static let repoRoot = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()

    private static let vectorsURL = repoRoot.appendingPathComponent("scripts/testvectors/transparency-log-v2.json")

    private static func err(_ code: TransparencyLog.LogError.Code, _ line: Int) -> Result<TransparencyLog.Snapshot, TransparencyLog.LogError> {
        .failure(TransparencyLog.LogError(code: code, line: line))
    }

    private static func realKeys() throws -> TransparencyLog.Keys {
        try #require(TransparencyLogConfig.logKeys)
    }

    private static func realLog() throws -> [String] {
        let text = try String(contentsOf: repoRoot.appendingPathComponent("transparency-log.ndjson"), encoding: .utf8)
        return text.split(separator: "\n", omittingEmptySubsequences: true).map(String.init)
    }

    // MARK: hostile and malformed lines (no signing key needed)

    /// A number the old decoder turned into `Int(Double)` and crashed on.
    @Test("a hostile binary_size is a shape error on its line, never a crash", arguments: [
        "1e30", "1e400", "99999999999999999999", "-1", "3.5", "true", "0", "007", "12345678901", "1E5", "+5", "\"5\"", "null",
    ])
    func hostileBinarySize(_ value: String) throws {
        var lines = try Self.realLog()
        let original = lines[8]
        let range = try #require(original.range(of: #""binary_size":"#))
        let tail = original[range.upperBound...]
        let end = try #require(tail.firstIndex(of: ","))
        lines[8] = String(original[..<range.upperBound]) + value + String(original[end...])
        let result = TransparencyLog.evaluate(Data((lines.joined(separator: "\n") + "\n").utf8), keys: try Self.realKeys())
        #expect(result == Self.err(.badShape, 9))
    }

    @Test("file level limits")
    func fileLimits() throws {
        let keys = try Self.realKeys()
        #expect(TransparencyLog.evaluate(Data(), keys: keys) == Self.err(.empty, 0))
        #expect(TransparencyLog.evaluate(Data(count: TransparencyLog.Limits.maxLogBytes + 1), keys: keys) == Self.err(.tooLarge, 0))
        let many = Data(repeating: 0x0A, count: TransparencyLog.Limits.maxLines + 1)
        #expect(TransparencyLog.evaluate(many, keys: keys) == Self.err(.tooManyLines, 0))
        // A blank line is a line, and it does not fit the grammar.
        #expect(TransparencyLog.evaluate(Data("\n\n".utf8), keys: keys) == Self.err(.badShape, 1))
        let tooLong = Data(repeating: 0x41, count: TransparencyLog.Limits.maxLineBytes + 1)
        #expect(TransparencyLog.evaluate(tooLong, keys: keys) == Self.err(.badShape, 1))
    }

    @Test("a CR, a space or a reordered key is a shape error")
    func shapeVariants() throws {
        let keys = try Self.realKeys()
        let lines = try Self.realLog()
        func evaluate(replacing target: String, with new: String) -> Result<TransparencyLog.Snapshot, TransparencyLog.LogError> {
            var copy = lines
            copy[0] = copy[0].replacingOccurrences(of: target, with: new)
            return TransparencyLog.evaluate(Data((copy.joined(separator: "\n") + "\n").utf8), keys: keys)
        }
        #expect(evaluate(replacing: #""signed_at":"#, with: #""signed_at": "#) == Self.err(.badShape, 1))
        #expect(evaluate(replacing: #""binary_size":"#, with: #""binary_size":0"#) == Self.err(.badShape, 1))
        #expect(evaluate(replacing: #"="}"#, with: "=\"}\r") == Self.err(.badShape, 1))
        #expect(evaluate(replacing: #"{"entry":{"binary_sha256""#, with: #"{"entry":{"git_sha":"","binary_sha256""#) == Self.err(.badShape, 1))
    }

    // MARK: real log

    @Test("the real log evaluates to its ten builds, all active, none revoked")
    func realLogSnapshot() throws {
        let data = try Data(contentsOf: Self.repoRoot.appendingPathComponent("transparency-log.ndjson"))
        let snapshot = try TransparencyLog.evaluate(data, keys: Self.realKeys()).get()
        #expect(snapshot.headSeq >= 10)
        #expect(snapshot.lineSha256[9] == "099729e5fecb141cbffd47d051c0d249d8067bdfe1369452fcd04f99379a08ac")
        #expect(snapshot.activeHashes.count >= 10)
        #expect(snapshot.revoked.isEmpty || snapshot.headSeq > 10)
        #expect(snapshot.retiredAfter == nil || snapshot.headSeq > 10)
        #expect(snapshot.headSignedAt == snapshot.builds.last?.signedAt || snapshot.headSeq > 10)
    }

    @Test("the real log with its last line removed is a valid, shorter log that does not extend the full one")
    func truncatedLogDoesNotExtend() throws {
        let lines = try Self.realLog()
        let keys = try Self.realKeys()
        let full = try TransparencyLog.evaluate(Data((lines.joined(separator: "\n") + "\n").utf8), keys: keys).get()
        let shortLines = Array(lines.dropLast())
        let short = try TransparencyLog.evaluate(Data((shortLines.joined(separator: "\n") + "\n").utf8), keys: keys).get()
        #expect(full.extends(headSeq: short.headSeq, headLineSha256: short.headLineSha256))
        #expect(!short.extends(headSeq: full.headSeq, headLineSha256: full.headLineSha256))
    }

    // MARK: signing text

    /// The Festwerte of the design: three example entries with their
    /// signed text hashed. The signatures in the lines are filler; only
    /// the byte range of the entry and the assembly of the text count.
    @Test("the signed text of the example entries has the fixed hash", arguments: [
        (
            #"{"binary":"pizzini-relay","binary_sha256":"1111111111111111111111111111111111111111111111111111111111111111","binary_size":4700000,"git_sha":"2222222222222222222222222222222222222222","kind":"build","pins_sha256":"3333333333333333333333333333333333333333333333333333333333333333","prev":"90425818399b82c28155ad15979235019da0cf9c78e980696f08ab978a241ddf","seq":10,"signer":"primary"}"#,
            "2026-12-16T12:00:00Z",
            "41882af5132cc6800590295b8aef4a8397bc280a6247ade64cd66a96b9c10547",
        ),
        (
            #"{"kind":"revoke","prev":"1111111111111111111111111111111111111111111111111111111111111111","reason":"superseded by seq 10","revokes":["4444444444444444444444444444444444444444444444444444444444444444"],"seq":11,"signer":"primary"}"#,
            "2026-12-16T12:05:00Z",
            "e9a231e35eaffde0659ea7e89fe3716a80b44c1daf19c2d0ea4b7aca4b0985f6",
        ),
        (
            #"{"kind":"retire","last_good_seq":10,"prev":"1111111111111111111111111111111111111111111111111111111111111111","reason":"primary key lost","seq":12,"signer":"recovery"}"#,
            "2026-12-16T12:10:00Z",
            "83038c06fb2f18d6294a0f1d1ecbc17169e4de1e20c5aa2516c70caad4280560",
        ),
    ])
    func signedTextHash(entry: String, signedAt: String, expected: String) throws {
        let line = #"{"entry":"# + entry + #","signed_at":""# + signedAt
            + #"","sig_b64":""# + String(repeating: "A", count: 86)
            + #"==","sig_slh_dsa_b64":""# + String(repeating: "A", count: 10_475) + #"="}"#
        let message = try #require(TransparencyLog.signedMessage(forLine: Array(line.utf8)))
        #expect(message == Data((entry + "\n" + signedAt).utf8))
        let digest = SHA256.hash(data: message).map { String(format: "%02x", $0) }.joined()
        #expect(digest == expected)
    }

    // MARK: verdicts and the outbound rule

    private static func snapshot(builds: [(String, String)], revoked: [String]) -> TransparencyLog.Snapshot {
        TransparencyLog.Snapshot(
            builds: builds.enumerated().map { index, build in
                TransparencyLog.Build(
                    binary: build.0, binarySha256: build.1, binarySize: 1, gitSha: String(repeating: "0", count: 40),
                    seq: index + 1, signedAt: "2026-12-16T12:00:00Z",
                )
            },
            revoked: revoked.sorted(),
            headSeq: builds.count,
            headLineSha256: String(repeating: "0", count: 64),
            headSignedAt: "2026-12-16T12:00:00Z",
            retiredAfter: nil,
            lineSha256: Array(repeating: String(repeating: "0", count: 64), count: builds.count),
        )
    }

    private static let h1 = String(repeating: "1", count: 64)
    private static let h2 = String(repeating: "2", count: 64)
    private static let h3 = String(repeating: "3", count: 64)
    private static let h4 = String(repeating: "4", count: 64)

    @Test("verdict table")
    func verdictTable() {
        let s = Self.snapshot(
            builds: [("pizzini-relay", Self.h1), ("pizzini-relay", Self.h2), ("pizzini-review-contact", Self.h3)],
            revoked: [Self.h2, Self.h4],
        )
        func v(_ hash: String?, _ snapshot: TransparencyLog.Snapshot?) -> ChatStore.RelayAttestationVerdict {
            TransparencyLog.verdict(reportedSha256Hex: hash, snapshot: snapshot)
        }
        #expect(v(Self.h1, s) == .verified)
        #expect(v(Self.h1.uppercased(), s) == .verified)
        #expect(v(Self.h2, s) == .revoked)
        // Revoked wins whatever the kind, also for a hash that was never built.
        #expect(v(Self.h4, s) == .revoked)
        // A program of another kind is invisible to the app.
        #expect(v(Self.h3, s) == .mismatch)
        #expect(v(String(repeating: "9", count: 64), s) == .mismatch)
        #expect(v(Self.h1, nil) == .unverifiable)
        #expect(v(nil, nil) == .notEvaluated)
        #expect(v(nil, s) == .notEvaluated)
    }

    @Test("a revoke stays in force for a build line appended later")
    func revokedHashIsNeverActive() {
        let s = Self.snapshot(builds: [("pizzini-relay", Self.h1)], revoked: [Self.h1])
        #expect(s.activeHashes.isEmpty)
        #expect(s.activeRelayHashes.isEmpty)
        #expect(TransparencyLog.verdict(reportedSha256Hex: Self.h1, snapshot: s) == .revoked)
    }

    @Test("outbound rule per verdict")
    func outboundRule() {
        typealias V = ChatStore.RelayAttestationVerdict
        let table: [(V, bundled: Bool, custom: Bool)] = [
            (.verified, true, true),
            (.unverifiable, true, true),
            (.mismatch, true, true),
            (.notEvaluated, false, true),
            (.revoked, false, false),
        ]
        for row in table {
            #expect(TransparencyLog.outboundAllowed(verdict: row.0, isBundled: true) == row.bundled, "bundled \(row.0)")
            #expect(TransparencyLog.outboundAllowed(verdict: row.0, isBundled: false) == row.custom, "custom \(row.0)")
            #expect(ChatStore.shouldUseRelayForOutbound(isBundledRelay: true, verdict: row.0) == row.bundled)
            #expect(ChatStore.shouldUseRelayForOutbound(isBundledRelay: false, verdict: row.0) == row.custom)
        }
    }

    // MARK: shared vectors

    private struct VectorFile {
        let keys: TransparencyLog.Keys
        let lines: [String: String]
        let cases: [[String: Any]]
        let verdicts: [[String: Any]]

        init() throws {
            let root = try #require(try JSONSerialization.jsonObject(
                with: Data(contentsOf: TransparencyLogEvaluateTests.vectorsURL),
            ) as? [String: Any])
            let k = try #require(root["keys"] as? [String: String])
            func raw(_ name: String) throws -> Data {
                let text = try #require(k[name])
                return try #require(Data(base64Encoded: text))
            }
            keys = TransparencyLog.Keys(
                primaryEd: try raw("primary_ed"), primarySlh: try raw("primary_slh"),
                recoveryEd: try raw("recovery_ed"), recoverySlh: try raw("recovery_slh"),
            )
            lines = try #require(root["lines"] as? [String: String])
            cases = try #require(root["cases"] as? [[String: Any]])
            verdicts = (root["verdicts"] as? [[String: Any]]) ?? []
        }

        func log(_ c: [String: Any]) throws -> Data {
            let ids = try #require(c["log"] as? [String])
            var text = ""
            for id in ids { text += try #require(lines[id]) + "\n" }
            return Data(text.utf8)
        }
    }

    /// Needs `scripts/testvectors/transparency-log-v2.json`, which the
    /// infra tooling adds to the repository. Until that file is in the
    /// tree the test is skipped; with it, every case must match.
    @Test(
        "every shared vector gives the same code and line",
        .enabled(if: FileManager.default.fileExists(atPath: TransparencyLogEvaluateTests.vectorsURL.path)),
    )
    func sharedVectors() throws {
        let file = try VectorFile()
        #expect(file.cases.count >= 40)
        for c in file.cases {
            let name = try #require(c["name"] as? String)
            let expect = try #require(c["expect"] as? [String: Any])
            let result = TransparencyLog.evaluate(try file.log(c), keys: file.keys)
            if let code = expect["error"] as? String {
                let line = try #require(expect["line"] as? Int)
                guard case .failure(let e) = result else {
                    Issue.record("\(name): expected \(code)")
                    continue
                }
                #expect(e.code.rawValue == code && e.line == line, "\(name): got \(e.code.rawValue) \(e.line), want \(code) \(line)")
            } else if let ok = expect["ok"] as? [String: Any] {
                guard case .success(let s) = result else {
                    Issue.record("\(name): expected ok, got \(result)")
                    continue
                }
                #expect(s.headSeq == ok["head_seq"] as? Int, "\(name) head_seq")
                #expect(s.activeHashes == ok["active"] as? [String], "\(name) active")
                if let relay = ok["active_relay"] as? [String] { #expect(s.activeRelayHashes == relay, "\(name) active_relay") }
                #expect(s.revoked == ok["revoked"] as? [String], "\(name) revoked")
                #expect(s.retiredAfter == ok["retired_after"] as? Int, "\(name) retired_after")
                #expect(s.headLineSha256 == ok["head_line_sha256"] as? String, "\(name) head hash")
                #expect(s.headSignedAt == ok["head_signed_at"] as? String, "\(name) head time")
            } else {
                Issue.record("\(name): no expectation")
            }
        }
    }

    @Test(
        "every shared verdict vector gives the same verdict",
        .enabled(if: FileManager.default.fileExists(atPath: TransparencyLogEvaluateTests.vectorsURL.path)),
    )
    func sharedVerdicts() throws {
        let file = try VectorFile()
        #expect(!file.verdicts.isEmpty)
        for v in file.verdicts {
            let want = try #require(v["expect"] as? String)
            var snapshot: TransparencyLog.Snapshot?
            if let name = v["case"] as? String {
                let c = try #require(file.cases.first { ($0["name"] as? String) == name })
                snapshot = try? TransparencyLog.evaluate(file.log(c), keys: file.keys).get()
            }
            let got = TransparencyLog.verdict(reportedSha256Hex: v["hash"] as? String, snapshot: snapshot)
            #expect("\(got)" == want, "\(v["case"] ?? "none") \(v["hash"] ?? "none")")
        }
    }
}
