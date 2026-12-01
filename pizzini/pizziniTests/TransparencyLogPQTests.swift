import Foundation
import Testing
@testable import pizzini

/// Both operator signatures on the transparency log (ROADMAP Phase 1,
/// item 2): Ed25519 and SLH-DSA-SHA2-128s must verify, a missing or
/// broken SLH-DSA signature fails. Runs against the log committed in
/// the repository, so a log line that the app would reject cannot be
/// pushed without a red test.
@Suite("TransparencyLog: Ed25519 plus SLH-DSA")
struct TransparencyLogPQTests {
    /// Repository root, from this file's location
    /// (`pizzini/pizziniTests/…`). The simulator reads the host file
    /// system, so the committed files are reachable.
    private static let repoRoot = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()

    private static func committedLog() throws -> [TransparencyLog.SignedEntry] {
        let data = try Data(contentsOf: repoRoot.appendingPathComponent("transparency-log.ndjson"))
        return TransparencyLog.parseLog(data)
    }

    @Test("every entry of the committed log verifies with both keys")
    func committedLogVerifies() throws {
        let log = try Self.committedLog()
        #expect(log.count >= 4)
        for entry in log {
            #expect(entry.pqSignatureBase64 != nil)
            #expect(TransparencyLog.verify(entry) == .valid, "entry \(entry.entry.gitSha)")
        }
        #expect(TransparencyLog.verifiedCount(in: log) == log.count)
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

    @Test("an entry without the SLH-DSA signature does not verify")
    func missingPQSignatureFails() throws {
        let log = try Self.committedLog()
        let original = try #require(log.first)
        let stripped = TransparencyLog.SignedEntry(
            entry: original.entry,
            signedAt: original.signedAt,
            signatureBase64: original.signatureBase64,
            pqSignatureBase64: nil,
        )
        #expect(TransparencyLog.verify(stripped) == .pqSignatureMissing)
        #expect(TransparencyLog.contains(binarySha256Hex: original.entry.binarySha256Hex, in: [stripped]) == false)
    }

    @Test("a changed SLH-DSA signature does not verify")
    func tamperedPQSignatureFails() throws {
        let log = try Self.committedLog()
        let original = try #require(log.first)
        let b64 = try #require(original.pqSignatureBase64)
        var sig = try #require(Data(base64Encoded: b64))
        sig[100] ^= 0x01
        let tampered = TransparencyLog.SignedEntry(
            entry: original.entry,
            signedAt: original.signedAt,
            signatureBase64: original.signatureBase64,
            pqSignatureBase64: sig.base64EncodedString(),
        )
        #expect(TransparencyLog.verify(tampered) == .badSignature)
    }

    @Test("an SLH-DSA signature moved to another entry does not verify")
    func swappedPQSignatureFails() throws {
        let log = try Self.committedLog()
        #expect(log.count >= 2)
        let mixed = TransparencyLog.SignedEntry(
            entry: log[0].entry,
            signedAt: log[0].signedAt,
            signatureBase64: log[0].signatureBase64,
            pqSignatureBase64: log[1].pqSignatureBase64,
        )
        #expect(TransparencyLog.verify(mixed) == .badSignature)
    }

    @Test("parseSignedEntry reads sig_slh_dsa_b64 and tolerates its absence")
    func parsesPQField() {
        let with = #"{"entry":{"binary_sha256":"a","binary_size":1,"git_sha":"x"},"signed_at":"t","sig_b64":"AAAA","sig_slh_dsa_b64":"BBBB"}"#
        let without = #"{"entry":{"binary_sha256":"a","binary_size":1,"git_sha":"x"},"signed_at":"t","sig_b64":"AAAA"}"#
        #expect(TransparencyLog.parseSignedEntry(Data(with.utf8))?.pqSignatureBase64 == "BBBB")
        #expect(TransparencyLog.parseSignedEntry(Data(without.utf8))?.pqSignatureBase64 == nil)
    }
}
