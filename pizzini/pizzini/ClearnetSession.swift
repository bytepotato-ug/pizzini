import Foundation

/// Factory for the *isolated* clearnet sessions used by the two
/// documented Tor-bypass exceptions: the captive-portal probe
/// (`CaptivePortalProbe`) and the GitHub-hosted transparency-log fetch
/// (`TransparencyLog`). Each call site builds its own session from this
/// configuration — never `URLSession.shared` — so a cookie or cache
/// validator planted by one clearnet endpoint cannot ride to the other.
/// The two exceptions stay mutually unlinkable beyond the device IP
/// (F-TOR-02). Mirrors the isolation of `TransparencyLog.torSession()`,
/// minus the SOCKS proxy (these calls are clearnet by definition).
enum ClearnetSession {
    /// The one identity every clearnet request presents. CFNetwork would
    /// otherwise send "<app name>/<build> CFNetwork/<x> Darwin/<y>", which
    /// tells GitHub, Apple and the network operator that this is Pizzini and
    /// which build. A fixed, generic browser token carries none of that.
    nonisolated static let neutralUserAgent = "Mozilla/5.0"
    nonisolated static let neutralAcceptLanguage = "en"

    /// Applies the neutral identity to one request, on top of the session
    /// default, so the header holds however the session was built: no app or
    /// build in the User-Agent, a fixed language, no cookie handling.
    nonisolated static func neutralize(_ request: inout URLRequest) {
        request.setValue(neutralUserAgent, forHTTPHeaderField: "User-Agent")
        request.setValue(neutralAcceptLanguage, forHTTPHeaderField: "Accept-Language")
        request.httpShouldHandleCookies = false
    }

    /// An ephemeral, cookie-less, cache-less configuration.
    static func isolatedConfiguration(timeout: TimeInterval = 30) -> URLSessionConfiguration {
        let config = URLSessionConfiguration.ephemeral
        config.httpCookieAcceptPolicy = .never
        config.httpCookieStorage = nil
        config.urlCache = nil
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.timeoutIntervalForRequest = timeout
        config.httpShouldSetCookies = false
        config.httpAdditionalHeaders = [
            "User-Agent": neutralUserAgent,
            "Accept-Language": neutralAcceptLanguage,
        ]
        // Strict transport (ROADMAP Phase 1): both clearnet endpoints
        // (captive.apple.com, raw.githubusercontent.com) speak TLS 1.3,
        // measured 2026-12-01, so nothing older is offered. ATS already
        // refuses cleartext and TLS below 1.2 app-wide; the app has no
        // ATS exception, which `ATSPolicyTests` pins.
        config.tlsMinimumSupportedProtocolVersion = .TLSv13
        return config
    }

    /// A fresh isolated session. Built per call (never shared) so no
    /// cross-request state survives between the two clearnet exceptions.
    static func make(timeout: TimeInterval = 30) -> URLSession {
        URLSession(configuration: isolatedConfiguration(timeout: timeout))
    }
}
