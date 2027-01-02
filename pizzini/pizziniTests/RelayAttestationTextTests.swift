import Foundation
import Testing
@testable import pizzini

/// The attestation screen and the FAQ describe the relay's own report, not an
/// independent check, and they describe the same blocking rule the code applies.
@Suite("Relay attestation texts")
struct RelayAttestationTextTests {
    private static func source(_ name: String) throws -> String {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("pizzini").appendingPathComponent(name)
        return try String(contentsOf: url, encoding: .utf8)
    }

    @Test("the screen does not claim a verification or an audit")
    func screenDoesNotOverclaim() throws {
        let text = try Self.source("RelayAttestationView.swift")
        #expect(!text.contains("Verified against"))
        #expect(!text.contains("audited build"))
        #expect(!text.contains("checkmark.seal"))
        #expect(text.contains("The relay itself reports"))
        #expect(text.contains("Matches a signed build"))
        #expect(!text.contains("no revocation"))
    }

    @Test("only a revoked program and a silent bundled relay are blocked")
    func blockingSet() {
        typealias V = ChatStore.RelayAttestationVerdict
        let all: [V] = [.verified, .mismatch, .unverifiable, .notEvaluated, .revoked]
        let blockedBundled = all.filter { !ChatStore.shouldUseRelayForOutbound(isBundledRelay: true, verdict: $0) }
        let blockedCustom = all.filter { !ChatStore.shouldUseRelayForOutbound(isBundledRelay: false, verdict: $0) }
        #expect(Set(blockedBundled.map { "\($0)" }) == ["notEvaluated", "revoked"])
        #expect(blockedCustom == [.revoked])
    }
}
