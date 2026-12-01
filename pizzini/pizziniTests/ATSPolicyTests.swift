import Foundation
import Testing
@testable import pizzini

/// Strict App Transport Security (ROADMAP Phase 1, item 3). The app
/// ships with no `NSAppTransportSecurity` exception, so iOS refuses
/// cleartext HTTP and TLS below 1.2 for every URLSession load, and the
/// two clearnet sessions additionally require TLS 1.3. Tor traffic does
/// not use URLSession's TLS (the relay link is an onion service), so
/// ATS has nothing to relax for it. These tests make an exception that
/// slips into the build settings fail loudly.
@Suite("ATS policy")
struct ATSPolicyTests {
    /// Keys that weaken ATS. Any of them in the built Info.plist is a
    /// release blocker.
    private static let relaxingKeys = [
        "NSAllowsArbitraryLoads",
        "NSAllowsArbitraryLoadsForMedia",
        "NSAllowsArbitraryLoadsInWebContent",
        "NSAllowsLocalNetworking",
        "NSExceptionDomains",
    ]

    @Test("the built app has no ATS exception")
    func noATSException() {
        let info = Bundle.main.infoDictionary ?? [:]
        guard let ats = info["NSAppTransportSecurity"] as? [String: Any] else {
            // No dictionary at all: ATS defaults, the strictest setting.
            return
        }
        for key in Self.relaxingKeys {
            #expect(ats[key] == nil, "ATS exception \(key) present")
        }
    }

    @Test("the clearnet sessions require TLS 1.3")
    func clearnetRequiresTLS13() {
        #expect(ClearnetSession.isolatedConfiguration().tlsMinimumSupportedProtocolVersion == .TLSv13)
        #expect(ClearnetSession.make().configuration.tlsMinimumSupportedProtocolVersion == .TLSv13)
    }

    @Test("the clearnet endpoints are HTTPS")
    func clearnetEndpointsAreHTTPS() {
        #expect(CaptivePortalProbe.probeURL.scheme == "https")
        #expect(TransparencyLogConfig.logURL?.scheme == "https")
    }
}
