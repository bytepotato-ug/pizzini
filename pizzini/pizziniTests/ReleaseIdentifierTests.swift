import Foundation
import Testing

/// A release build must not write relay addresses or the network path to the
/// system log, and its diagnostics page must show no contacts or keys.
@Suite("Release builds name no relay, path or contact")
struct ReleaseIdentifierTests {
    private static let root = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()

    /// The lines of a source file a release build compiles.
    private func releaseLines(_ path: String) throws -> [String] {
        let source = try String(contentsOf: Self.root.appendingPathComponent(path), encoding: .utf8)
        var debug: [Bool?] = []  // per open #if: nil for other conditions
        var lines: [String] = []
        for line in source.components(separatedBy: "\n") {
            let word = line.trimmingCharacters(in: .whitespaces)
            if word.hasPrefix("#if ") {
                debug.append(word == "#if DEBUG" ? true : nil)
            } else if word == "#else", let last = debug.last, last != nil {
                debug[debug.count - 1] = false
            } else if word == "#endif" {
                _ = debug.popLast()
            } else if !debug.contains(true) {
                lines.append(line)
            }
        }
        return lines
    }

    @Test("no public log line carries a host or path", arguments: [
        "swift/Sources/PizziniCryptoCore/RelayClient.swift",
        "swift/Sources/PizziniTor/TorControllerArti.swift",
        "swift/Sources/PizziniTor/TorControllerCTor.swift",
    ])
    func publicLogLines(path: String) throws {
        let named = #/\\\((self\??\.)?(lastTargetHost|hostPrefix|host\b|endpoint\.description|address\.prefix|hsAddress|fp\b|previous\b)/#
        let offenders = try releaseLines(path).filter { $0.contains(".public") && $0.contains(named) }
        #expect(offenders == [])
    }

    @Test("the diagnostic log reaches the system log in debug builds only")
    func diagLog() throws {
        #expect(try !releaseLines("pizzini/pizzini/ChatStore.swift").contains { $0.contains("os_log(.debug, \"[pizzini.%{public}@]") })
    }

    @Test("the release diagnostics page shows state only", arguments: [
        "store.diagEvents", "store.state.contacts", "identityPub", "myCard", "store.state.relayHost)", "textSelection",
    ])
    func diagnostics(identifier: String) throws {
        #expect(try !releaseLines("pizzini/pizzini/DiagnosticsView.swift").contains { $0.contains(identifier) })
    }
}
