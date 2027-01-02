import Foundation
import Testing
import PizziniTor
@testable import PizziniCryptoCore

/// Live Tor check, off by default (needs the network and the production
/// relays). Run with
///
///     TEST_RUNNER_PIZZINI_LIVE_TOR=1 TEST_RUNNER_PIZZINI_TEST_ALLOW_NETWORK=1 \
///         xcodebuild test ... -only-testing:pizziniTests/TorLiveTests
///
/// The second variable lifts the test run guard, which otherwise refuses to
/// start Tor or connect a relay client inside a test run.
///
/// It bootstraps the app's real Tor transport (Arti by default, C tor in a
/// PIZZINI_C_TOR build), waits for 100 percent, connects one RelayClient
/// to each bundled relay and appends the timings to
/// `$TMPDIR/tor-live-timings.txt` (printed in the test log too).
/// For a warm start run it a second time without uninstalling the app
/// from the simulator (the state directory is kept).
@Suite("Live Tor transport", .serialized)
struct TorLiveTests {
    static let enabled = ProcessInfo.processInfo.environment["PIZZINI_LIVE_TOR"] == "1"

    @MainActor
    @Test("bootstrap to 100 percent and connect to every bundled relay", .enabled(if: TorLiveTests.enabled))
    func bootstrapAndConnectRelays() async throws {
        var lines: [String] = []
        func note(_ s: String) {
            print("[tor-live] \(s)")
            lines.append(s)
        }

        let tor = TorController.shared
        let t0 = Date()
        let endpoint = try await tor.bootstrap()
        let bootstrap = Date().timeIntervalSince(t0)
        note("bootstrap: \(String(format: "%.2f", bootstrap)) s, progress=\(tor.bootstrapProgress), ready=\(tor.isReady), endpoint=\(endpoint)")
        #expect(tor.isReady)
        #expect(tor.bootstrapProgress == 100)
        if case .unix = endpoint {} else { note("endpoint is TCP (C tor build)") }

        var clients: [RelayClient] = []
        for relay in RelayRegistry.trusted {
            let client = RelayClient(
                myIdentity: Data(repeating: 0x42, count: 33),
                myDeliveryTokenVerifyKey: Data(repeating: 0, count: 32),
                signer: { _ in nil }
            )
            clients.append(client)
            let start = Date()
            client.connect(to: relay.host, port: relay.port)
            var reached = false
            let deadline = start.addingTimeInterval(180)
            while Date() < deadline {
                if client.state == .connected { reached = true; break }
                if case .failed(let why) = client.state { note("\(relay.label): failed \(why)"); break }
                try await Task.sleep(nanoseconds: 100_000_000)
            }
            let took = Date().timeIntervalSince(start)
            note("\(relay.label): \(reached ? "connected" : "NOT connected") after \(String(format: "%.2f", took)) s")
            #expect(reached, "\(relay.label) did not connect")
        }
        for c in clients { c.disconnect() }

        let file = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("tor-live-timings.txt")
        let stamp = ISO8601DateFormatter().string(from: Date())
        let text = "== \(stamp)\n" + lines.joined(separator: "\n") + "\n"
        if let h = try? FileHandle(forWritingTo: file) {
            h.seekToEndOfFile(); h.write(Data(text.utf8)); try? h.close()
        } else {
            try? text.write(to: file, atomically: true, encoding: .utf8)
        }
        note("timings written to \(file.path)")
    }
}
