import Foundation

/// Verdict from a single probe to Apple's captive-portal detection
/// endpoint. Drives the user-facing banner copy when a Tor bootstrap
/// stalls — the user needs to know *why* (sign-in page hijack vs
/// genuinely no network) to act, and the bootstrap UI alone can't
/// distinguish them.
public enum CaptivePortalVerdict: Equatable, Sendable {
    /// The endpoint replied 200 with the expected body. The network
    /// is open; Tor is just slow on this connection. No banner.
    case none
    /// Non-200 reply, redirect, or unexpected body. A captive portal
    /// is intercepting HTTP, and the user needs to open Safari to
    /// complete the sign-in flow before Tor can dial.
    case portal
    /// The probe itself failed (timeout, no route, DNS error). Not a
    /// portal — the device has no working internet at all.
    case networkDown
}

/// Pure verdict function. Encapsulates the policy for interpreting
/// Apple's captive-portal endpoint so it can be exercised in unit
/// tests without round-tripping a real request.
///
/// The endpoint contract (Apple's Captive Network Assistant flow): a
/// network with no portal returns exactly Apple's success document.
/// Measured on 2026-12-01 for `/` and `/hotspot-detect.html`, over
/// HTTP and HTTPS alike: `<HTML><HEAD><TITLE>Success</TITLE></HEAD>`
/// `<BODY>Success</BODY></HTML>` plus a newline. The bare word
/// `Success` (older endpoint form) is accepted too. Anything else
/// (non-200, redirect, a different body) is a portal injecting its
/// own response. The match is exact after trimming whitespace, never
/// a substring, so a login page that happens to contain the word
/// "Success" stays a portal. A nil response means the request itself
/// failed; see `CaptivePortalProbe.verdict(for:)` for how errors map.
public func captivePortalVerdict(
    response: HTTPURLResponse?,
    body: Data?,
) -> CaptivePortalVerdict {
    guard let response else { return .networkDown }
    guard response.statusCode == 200 else { return .portal }
    guard let body, let text = String(data: body, encoding: .utf8) else {
        return .portal
    }
    let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
    return captivePortalSuccessBodies.contains(trimmed) ? .none : .portal
}

/// The exact bodies Apple's endpoint serves on an open network.
let captivePortalSuccessBodies: Set<String> = [
    "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>",
    "Success",
]

/// Networking helper that runs the probe. Kept thin — the
/// load-bearing logic lives in `captivePortalVerdict`. The probe URL
/// is the only documented clearnet exception added by this code; see
/// `docs/threat-model.md` for the policy.
///
/// Uses an isolated, cookie-less `ClearnetSession` rather than
/// `URLSession.shared` so a portal-set cookie can't ride to the
/// transparency-log fetch (F-TOR-02). Both are explicit clearnet calls
/// because neither can ride Tor by definition (the portal probe IS the
/// test for whether the network is intercepting clearnet; if it could
/// ride Tor we wouldn't be probing).
enum CaptivePortalProbe {
    /// Apple's captive-portal detection endpoint, over HTTPS. The
    /// plain-HTTP form never left the device: App Transport Security
    /// blocks cleartext loads and the app grants no exception (strict
    /// ATS, ROADMAP Phase 1), so every probe ended as `.networkDown`.
    /// Over HTTPS a portal cannot answer for Apple's host; it shows up
    /// as a TLS failure or a redirect, both mapped to `.portal`.
    static let probeURL = URL(string: "https://captive.apple.com/hotspot-detect.html")!

    /// Returns the verdict for a single probe round-trip. `timeout`
    /// is short on purpose — a stalled tor bootstrap has been
    /// happening for >30 s before we even consider probing, so the
    /// probe itself must not extend the user's "Connecting…" state
    /// by another long wait.
    static func run(timeout: TimeInterval = 5, session: URLSession? = nil) async -> CaptivePortalVerdict {
        var request = URLRequest(url: probeURL)
        request.httpMethod = "GET"
        request.timeoutInterval = timeout
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        ClearnetSession.neutralize(&request)
        do {
            let session = session ?? ClearnetSession.make(timeout: timeout)
            let (data, response) = try await session.data(for: request)
            return captivePortalVerdict(
                response: response as? HTTPURLResponse,
                body: data,
            )
        } catch {
            return verdict(for: error)
        }
    }

    /// Maps a failed probe request to a verdict. A portal that
    /// intercepts HTTPS presents its own certificate (or breaks the
    /// handshake), which surfaces as a TLS error: that is `.portal`.
    /// Everything else (timeout, no route, DNS failure, offline) is
    /// `.networkDown`.
    static func verdict(for error: Error) -> CaptivePortalVerdict {
        guard let urlError = error as? URLError else { return .networkDown }
        switch urlError.code {
        case .serverCertificateUntrusted,
             .serverCertificateHasBadDate,
             .serverCertificateHasUnknownRoot,
             .serverCertificateNotYetValid,
             .clientCertificateRejected,
             .clientCertificateRequired,
             .secureConnectionFailed,
             .appTransportSecurityRequiresSecureConnection:
            return .portal
        default:
            return .networkDown
        }
    }
}
