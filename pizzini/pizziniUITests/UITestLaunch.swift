import XCTest

extension XCUIApplication {
    /// Launches the app for a UI test that needs no network. The marker makes
    /// the Debug-only test guard keep Tor down and the bundled production
    /// relays undialled; the app process of a UI test does not see the
    /// XCTest variables the unit-test host gets.
    func launchOffline() {
        launchEnvironment["PIZZINI_UI_TEST_NO_NETWORK"] = "1"
        launch()
    }
}
