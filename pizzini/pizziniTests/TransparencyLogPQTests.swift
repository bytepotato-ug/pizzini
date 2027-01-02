import Foundation
import Testing
@testable import pizzini

/// Both operator signatures on the transparency log (ROADMAP Phase 1,
/// item 2): Ed25519 and SLH-DSA-SHA2-128s must verify, a missing or
/// broken SLH-DSA signature fails the whole log. Runs against the log
/// committed in the repository, so a log line that the app would reject
/// cannot be pushed without a red test.
@Suite("TransparencyLog: Ed25519 plus SLH-DSA")
struct TransparencyLogPQTests {
    /// Repository root, from this file's location
    /// (`pizzini/pizziniTests/…`). The simulator reads the host file
    /// system, so the committed files are reachable.
    private static let repoRoot = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()

    private static func committedLogText() throws -> String {
        try String(contentsOf: repoRoot.appendingPathComponent("transparency-log.ndjson"), encoding: .utf8)
    }

    private static func evaluate(_ text: String) -> Result<TransparencyLog.Snapshot, TransparencyLog.LogError> {
        guard let keys = TransparencyLogConfig.logKeys else {
            Issue.record("no pinned keys")
            return .failure(TransparencyLog.LogError(code: .badSignature, line: 0))
        }
        return TransparencyLog.evaluate(Data(text.utf8), keys: keys)
    }

    /// Replace the first character after `marker` in `line` by a different
    /// base64 character, which keeps the line inside the grammar.
    private static func flip(_ line: String, after marker: String, offset: Int = 10) -> String {
        let range = line.range(of: marker)!
        let index = line.index(range.upperBound, offsetBy: offset)
        var chars = Array(line)
        let pos = line.distance(from: line.startIndex, to: index)
        chars[pos] = chars[pos] == "A" ? "B" : "A"
        return String(chars)
    }

    private static func lines(_ text: String) -> [String] {
        text.split(separator: "\n", omittingEmptySubsequences: true).map(String.init)
    }

    @Test("the committed log verifies with both keys, as a whole")
    func committedLogVerifies() throws {
        let snapshot = try Self.evaluate(Self.committedLogText()).get()
        #expect(snapshot.headSeq >= 10)
        // Every line of the legacy part is an effective build.
        #expect(snapshot.builds.count >= 10)
        #expect(snapshot.lineSha256.count == snapshot.headSeq)
    }

    @Test("the committed log still has the ten original lines byte for byte")
    func legacyLinesUnchanged() throws {
        let snapshot = try Self.evaluate(Self.committedLogText()).get()
        let expected = [
            "c19ebf29cc2659ab995ada4bd2655bb74a90eaed50ed59e0440427e12c5ce7b5",
            "6543336c248e353b38d04cada260d015ac02f43621506598450c4a3bb5f90909",
            "a40dcc239351ab90f5399c343fc76a61ec0df4278467bb7bad7b76244c1aa0c6",
            "71371c27ef061d67f8a74b29a8f68f4d629eb891d5a4762ba8f930a29df21522",
            "e83734c4e7627c779efa446a50c171438d95ab1850d3dd626c0e75700a69e0e9",
            "02bb67195f48343bf8589e390ca990131928bcad6227578a447f04d9535e3563",
            "978e02793dcc71a595b21886cb7ff8b0ab419417020626fd3be215f56fee54ed",
            "9a2ba4b92169d28687d05694ba9400e447dd7a71c34f523f9d1fcc4e73b4d1c9",
            "90425818399b82c28155ad15979235019da0cf9c78e980696f08ab978a241ddf",
            "099729e5fecb141cbffd47d051c0d249d8067bdfe1369452fcd04f99379a08ac",
        ]
        #expect(Array(snapshot.lineSha256.prefix(10)) == expected)
    }

    @Test("the pinned SLH-DSA key is the one in operator-key-slh-dsa.pub.pem")
    func pinnedKeyMatchesPEM() throws {
        let pem = try String(
            contentsOf: Self.repoRoot.appendingPathComponent("operator-key-slh-dsa.pub.pem"),
            encoding: .utf8,
        )
        let b64 = pem.split(separator: "\n").filter { !$0.hasPrefix("-----") }.joined()
        let der = try #require(Data(base64Encoded: b64))
        // SubjectPublicKeyInfo for SLH-DSA-SHA2-128s: 18 bytes of framing,
        // then the raw 32-byte key.
        #expect(der.count == 50)
        #expect(der.suffix(32) == TransparencyLogConfig.operatorPQVerifyKey)
    }

    @Test("a changed SLH-DSA signature rejects the log")
    func tamperedPQSignatureFails() throws {
        var lines = Self.lines(try Self.committedLogText())
        lines[0] = Self.flip(lines[0], after: #""sig_slh_dsa_b64":""#, offset: 100)
        let result = Self.evaluate(lines.joined(separator: "\n") + "\n")
        #expect(result == .failure(TransparencyLog.LogError(code: .badSignature, line: 1)))
    }

    @Test("a changed Ed25519 signature rejects the log")
    func tamperedEdSignatureFails() throws {
        var lines = Self.lines(try Self.committedLogText())
        lines[2] = Self.flip(lines[2], after: #""sig_b64":""#, offset: 10)
        let result = Self.evaluate(lines.joined(separator: "\n") + "\n")
        #expect(result == .failure(TransparencyLog.LogError(code: .badSignature, line: 3)))
    }

    @Test("an SLH-DSA signature moved to another entry rejects the log")
    func swappedPQSignatureFails() throws {
        var lines = Self.lines(try Self.committedLogText())
        #expect(lines.count >= 2)
        let marker = #""sig_slh_dsa_b64":""#
        let first = lines[0].range(of: marker)!
        let second = lines[1].range(of: marker)!
        lines[0] = String(lines[0][..<first.upperBound]) + String(lines[1][second.upperBound...])
        let result = Self.evaluate(lines.joined(separator: "\n") + "\n")
        #expect(result == .failure(TransparencyLog.LogError(code: .badSignature, line: 1)))
    }

    @Test("a changed entry byte rejects the log")
    func tamperedEntryFails() throws {
        var lines = Self.lines(try Self.committedLogText())
        // Same length and still inside the grammar, so only the signature can catch it.
        let range = lines[4].range(of: #""git_sha":""#)!
        var chars = Array(lines[4])
        let pos = lines[4].distance(from: lines[4].startIndex, to: range.upperBound)
        chars[pos] = chars[pos] == "a" ? "b" : "a"
        lines[4] = String(chars)
        let result = Self.evaluate(lines.joined(separator: "\n") + "\n")
        #expect(result == .failure(TransparencyLog.LogError(code: .badSignature, line: 5)))
    }

    @Test("a log without any pinned key pair cannot be evaluated")
    func noKeysNoSnapshot() throws {
        let data = Data(try Self.committedLogText().utf8)
        let wrong = TransparencyLog.Keys(primaryEd: Data(repeating: 1, count: 32), primarySlh: Data(repeating: 2, count: 32))
        let result = TransparencyLog.evaluate(data, keys: wrong)
        #expect(result == .failure(TransparencyLog.LogError(code: .badSignature, line: 1)))
    }
}
