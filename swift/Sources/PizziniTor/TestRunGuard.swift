import Foundation

/// Keeps a test run away from the Tor network and the bundled production
/// relays.
///
/// The app test target runs inside the real app as its host, so the launch
/// path (the chat store's relay connect) and every test that builds a store
/// would otherwise start Tor and dial the fleet's onion addresses over and
/// over. The two chokepoints, `TorController.bootstrap()` and
/// `RelayClient.connect(to:port:)`, ask this guard before they do anything.
///
/// The check exists in Debug builds only. A Release build compiles it out, so
/// an environment variable on a shipped app can never cut it off from the
/// network. A test that really needs the network (none today) sets
/// `PIZZINI_TEST_ALLOW_NETWORK=1` in the test runner's environment.
///
/// UI tests launch the app as a separate process that does not receive the
/// XCTest variables, so they mark the launch themselves with
/// `PIZZINI_UI_TEST_NO_NETWORK=1` in `launchEnvironment`.
public enum TestRunGuard {
    /// True when the process is an XCTest or Swift Testing host and the
    /// network was not requested explicitly.
    public static var blocksNetwork: Bool {
        #if DEBUG
        return cached
        #else
        return false
        #endif
    }

    #if DEBUG
    private static let cached: Bool = {
        let env = ProcessInfo.processInfo.environment
        guard env["XCTestConfigurationFilePath"] != nil
                || env["XCTestBundlePath"] != nil
                || env["XCTestSessionIdentifier"] != nil
                || env["PIZZINI_UI_TEST_NO_NETWORK"] == "1" else { return false }
        return env["PIZZINI_TEST_ALLOW_NETWORK"] != "1"
    }()
    #endif
}
