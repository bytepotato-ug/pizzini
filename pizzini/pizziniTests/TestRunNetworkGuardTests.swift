import Foundation
import PizziniCryptoCore
import PizziniTor
import Testing

/// The app tests run inside the real app, so anything the launch path or a
/// test does with the relay fleet would reach the production relays through
/// Tor. These tests fail if a test run starts Tor or dials a bundled onion.
@MainActor
struct TestRunNetworkGuardTests {
    private func client() -> RelayClient {
        RelayClient(
            myIdentity: Data(repeating: 1, count: 32),
            myDeliveryTokenVerifyKey: Data(repeating: 2, count: 32),
            deviceID: 1,
            taggedSigner: { _, _ in nil },
        )
    }

    @Test func testRunIsRecognised() {
        #expect(TestRunGuard.blocksNetwork)
    }

    @Test func everyBundledRelayRefusesToDialWithoutStartingTor() {
        for relay in RelayRegistry.trusted {
            let c = client()
            c.connect(to: relay.host, port: relay.port)
            // The refusal is synchronous: no dial task was created.
            #expect(c.state == .failed(RelayClient.blockedInTestRunText))
        }
        #expect(!TorController.shared.isReady)
    }

    @Test func torBootstrapIsRefused() async {
        do {
            _ = try await TorController.shared.bootstrap()
            Issue.record("bootstrap() started Tor in a test run")
        } catch TorControllerError.blockedInTestRun {
            // expected
        } catch {
            Issue.record("unexpected error \(error)")
        }
        #expect(!TorController.shared.isReady)
    }
}
