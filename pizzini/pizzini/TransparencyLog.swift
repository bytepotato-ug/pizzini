import CryptoKit
import Foundation
import PizziniCryptoCore
import PizziniTor

/// Client-side checker for the operator-signed transparency log of relay
/// binary deploys.
///
/// **The trust chain end-to-end:**
///
///   1. Pizzini is open source (AGPL).
///   2. `scripts/build-relay-release.sh` produces a deterministic
///      binary and prints `{git_sha, binary_sha256, binary_size}`.
///   3. The operator signs an entry for that binary twice, with an offline
///      Ed25519 key and an offline SLH-DSA-SHA2-128s key, via
///      `scripts/sign-transparency-entry.sh` and appends the signed
///      line to a public log file (NDJSON). Later lines can withdraw a
///      program (`revoke`) or replace the operating key (`retire`).
///   4. The relay's `STATUS_RESPONSE` frame reports the SHA-256 of
///      `/proc/self/exe` at runtime.
///   5. `TransparencyLog.evaluate(_:keys:)` (TransparencyLogEvaluate.swift)
///      checks the whole file against the pinned public keys
///      (`TransparencyLogConfig`) and returns a `Snapshot`;
///      `TransparencyLog.verdict(reportedSha256Hex:snapshot:)` turns a
///      reported hash into the verdict the `RelayAttestationView` shows.
///
/// **What this defends against**: an operator with their relay host
/// compromised cannot make the running binary look legitimate to
/// clients: they would need the offline operator signing key. Entries
/// carry `signed_at`, a sequence number and the hash of the previous
/// line, so removing, inserting or reordering a line breaks the chain.
/// A withdrawn program stays withdrawn, because a `revoke` line is
/// progress for the rollback guard while removing a line is not.
/// `fetchAndCache` remembers the head of the last accepted log and
/// refuses a log that does not extend it.
///
/// **What this does NOT defend against**: an attacker who
/// exfiltrates the operator's signing key (the recovery key pair exists
/// for that case), and a compromised relay host that reports a genuine
/// hash while running other code: the hash is the relay's own claim.
enum TransparencyLog {
}

/// Per-deployment configuration for the transparency log. The
/// operator edits this file (or patches it at build time) with
/// their actual verify key + log URL before distributing the iOS
/// app. Default values are intentionally blank so an
/// unconfigured build refuses to claim "verified" for any entry —
/// the worst failure mode for a transparency-log feature is
/// silently approving everything.
enum TransparencyLogConfig {
    /// Operator's Ed25519 public key, base64 of the raw 32-byte
    /// form (the same string
    /// `scripts/generate-operator-key.sh` prints under "Raw
    /// Ed25519 public key (base64)"). Empty default = no log
    /// verification (UI renders "not configured").
    nonisolated static let operatorVerifyKeyBase64: String = "QlHwZ2S6RoU2B4J7ucPYAZueCIbiJaFZsyVawnhylpg="

    /// Operator's SLH-DSA-SHA2-128s public key (FIPS 205), base64 of
    /// the raw 32 bytes (PK.seed || PK.root), the last 32 bytes of the
    /// DER in `operator-key-slh-dsa.pub.pem`. Second, hash-based trust
    /// root next to the Ed25519 key since 2026-12-01; every entry must
    /// carry a valid signature from both.
    nonisolated static let operatorPQVerifyKeyBase64: String = "NH/CXOKZsf1k2y7IAeyKmk5u/Q67J+UefjwqIqLzj1k="

    /// FIPS 205 context string of the SLH-DSA signature. Must match
    /// `SLH_CONTEXT` in `scripts/sign-transparency-entry.sh`.
    nonisolated static let pqSignatureContext = Data("pizzini-transparency-log-v1".utf8)

    /// Decoded SLH-DSA key, nil when unset or not 32 bytes.
    nonisolated static var operatorPQVerifyKey: Data? {
        let trimmed = operatorPQVerifyKeyBase64.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let raw = Data(base64Encoded: trimmed), raw.count == 32 else { return nil }
        return raw
    }

    /// The keys `TransparencyLog.evaluate` checks against. The recovery
    /// pair is not pinned in this build yet, so a line signed by the
    /// recovery key fails the whole log (fail closed). Nil when the
    /// primary pair is not configured.
    nonisolated static var logKeys: TransparencyLog.Keys? {
        guard let ed = operatorVerifyKey?.rawRepresentation, let slh = operatorPQVerifyKey else { return nil }
        return TransparencyLog.Keys(primaryEd: ed, primarySlh: slh)
    }

    /// Public URL of the operator's NDJSON transparency log file.
    /// MUST be hosted on infrastructure **independent of the
    /// relay** (GitHub Pages, IPFS, an operator-owned static
    /// site) — fetching the log through the same channel that
    /// serves a potentially-tampered binary would defeat the
    /// purpose. TLS is sufficient for transport integrity; the
    /// E2E signature provides cryptographic integrity.
    /// Empty default = no automatic fetch (UI renders
    /// "log URL not configured").
    ///
    /// Points at the canonical iOS repo's raw view. The repo IS the
    /// source of truth for the signed log — entries are appended via
    /// `scripts/sign-transparency-entry.sh` and committed alongside
    /// the binary SHA they attest to. The fetch is Tor-routed for
    /// `.onion` hosts via `torSession`; for this clearnet GitHub
    /// host the fetch goes through `URLSession.shared` (documented
    /// IP-leak trade-off, see `fetchAndCache` comment).
    nonisolated static let logURLString: String = "https://raw.githubusercontent.com/bytepotato-ug/pizzini/main/transparency-log.ndjson"

    /// Decoded form. Returns nil for unset / malformed keys —
    /// `logKeys` is nil then, so the UI can
    /// surface "transparency log not configured" rather than a
    /// confusing "signature invalid".
    nonisolated static var operatorVerifyKey: Curve25519.Signing.PublicKey? {
        let trimmed = operatorVerifyKeyBase64
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              let raw = Data(base64Encoded: trimmed),
              raw.count == 32,
              let key = try? Curve25519.Signing.PublicKey(rawRepresentation: raw)
        else { return nil }
        return key
    }

    /// Decoded log URL. `https://` is accepted for any host. `http://`
    /// is accepted ONLY for a `.onion` host (PZ-M20): a Tor hidden
    /// service already provides end-to-end transport confidentiality and
    /// cryptographic authentication of the onion address, so a clearnet
    /// active attacker can't substitute the body, and entries are
    /// Ed25519-signed on top. Clearnet `http://` stays rejected — there
    /// an attacker could swap the response. This lets the log fetch move
    /// onto an operator `.onion` mirror (killing the GitHub reconnect
    /// beacon) without requiring TLS termination on the hidden service.
    nonisolated static var logURL: URL? {
        let trimmed = logURLString.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              let url = URL(string: trimmed),
              urlSchemeIsAcceptable(url)
        else { return nil }
        return url
    }

    /// Pure scheme/host gate for the log URL, extracted so the
    /// onion-only `http://` exception can be unit-tested.
    nonisolated static func urlSchemeIsAcceptable(_ url: URL) -> Bool {
        switch url.scheme?.lowercased() {
        case "https":
            return true
        case "http":
            return url.host?.hasSuffix(".onion") == true
        default:
            return false
        }
    }
}

// MARK: - TransparencyLog network fetch + on-disk cache

extension TransparencyLog {
    /// Failure modes surfaced to the host. Each maps cleanly to a
    /// UI string — the UI doesn't need to know about HTTP status
    /// codes, just whether the user should retry / wait / panic.
    enum FetchError: Error, Equatable, Sendable {
        /// `TransparencyLogConfig.logURLString` is empty or not
        /// HTTPS. Treated as user-actionable (operator should
        /// configure the build) rather than a transient network
        /// failure.
        case urlNotConfigured
        /// HTTP layer rejected the request (non-2xx status,
        /// timeout, DNS failure, etc.). The wrapped String is
        /// developer-facing.
        case http(String)
        /// Body downloaded but is not a valid log: `evaluate` rejects a
        /// log as a whole, so one bad line, a broken chain or a wrong
        /// signature leaves no entries at all. Treated separately from
        /// `http` because the network worked; the data did not.
        case empty
        /// **Rollback defence.** The fetched log does not extend the log
        /// accepted before (it is shorter, or carries a different line
        /// where the remembered head sits), or it is older than the
        /// legacy `signed_at` floor. Returned by `fetchAndCache` so the
        /// host can surface a stronger warning than a normal load
        /// failure ("an attacker may be feeding you a stale log").
        case rollback
        /// Filesystem error while writing or reading the cache.
        case cache(String)
    }

    /// Path of the persistent on-disk cache. Lives in
    /// `Library/Caches/` so iOS may evict it under disk pressure
    /// (recoverable — a re-fetch replays the public log) and so
    /// it is **never** included in iCloud / Finder backups —
    /// matching the chat DB's anti-backup posture.
    static func cacheURL() throws -> URL {
        let cachesDir = try FileManager.default.url(
            for: .cachesDirectory,
            in: .userDomainMask,
            appropriateFor: nil,
            create: true
        )
        return cachesDir.appendingPathComponent("pizzini-transparency-log.ndjson", isDirectory: false)
    }

    /// The last accepted log head: its line count and the SHA-256 of its
    /// last line. A later log is only accepted if the line at that
    /// position is unchanged, which also makes removing or replacing an
    /// earlier line impossible.
    struct Head: Equatable, Sendable {
        let seq: Int
        let lineSha256: String
    }

    /// Removes the cached log and the legacy watermark sidecar. Used by the
    /// duress wipe: the cache names the log entries this device fetched and
    /// the file's dates say since when Pizzini ran here. True when neither
    /// file is left. The head, the ETag and the fetch times live in
    /// `UserDefaults`; they are removed here too, so the wipe does not
    /// depend on the sweep of the whole domain.
    @discardableResult
    static func eraseCache(cachesDirectory: URL? = nil, defaults: UserDefaults = .standard) -> Bool {
        let fm = FileManager.default
        let urls: [URL]
        if let cachesDirectory {
            urls = [
                cachesDirectory.appendingPathComponent("pizzini-transparency-log.ndjson", isDirectory: false),
                cachesDirectory.appendingPathComponent("pizzini-transparency-log-watermark", isDirectory: false),
            ]
        } else {
            urls = [try? cacheURL(), try? legacyWatermarkURL()].compactMap { $0 }
            if urls.count < 2 { return false }
        }
        var clean = eraseDefaults(defaults)
        for url in urls {
            do {
                try fm.removeItem(at: url)
            } catch let error as NSError where error.domain == NSCocoaErrorDomain && error.code == NSFileNoSuchFileError {
                // Already gone.
            } catch {
                clean = false
            }
            if fm.fileExists(atPath: url.path) { clean = false }
        }
        return clean
    }

    /// UserDefaults key holding the accepted head as `"<seq>:<hex64>"`.
    /// Stored in UserDefaults, NOT the evictable `Library/Caches` dir, so
    /// iOS reclaiming disk space cannot silently reset the rollback floor
    /// (F-TL-03): the floor must be at least as durable as the decision
    /// it gates, while the log cache itself is re-fetchable.
    private static let headDefaultsKey = "pizzini.transparencyLog.head"

    /// Legacy floor of the pre-chain format: the highest `signed_at` ever
    /// seen, as a `timeIntervalSince1970` Double. Read as an extra lower
    /// bound until the first log is accepted under the new rule, then
    /// removed.
    private static let watermarkDefaultsKey = "pizzini.transparencyLog.signedAtWatermark"

    /// Legacy sidecar location for the watermark (pre-F-TL-03, in
    /// `Library/Caches`). Read once on migration so an app upgrade
    /// doesn't momentarily drop the floor to nil; never written.
    private static func legacyWatermarkURL() throws -> URL {
        let cachesDir = try FileManager.default.url(
            for: .cachesDirectory,
            in: .userDomainMask,
            appropriateFor: nil,
            create: true,
        )
        return cachesDir.appendingPathComponent("pizzini-transparency-log-watermark", isDirectory: false)
    }

    /// Parse an entry's `signed_at` (RFC3339 UTC, e.g.
    /// `2026-05-13T09:56:16Z`) into a `Date`. Returns nil for any
    /// unparseable value.
    static func parseSignedAt(_ raw: String) -> Date? {
        // Whole-second UTC is what the signer emits and what the line
        // grammar allows; fractional seconds stay accepted for the legacy
        // floor comparison. `.withFractionalSeconds` parses ONLY the
        // fractional form, so the plain form is tried first.
        let fmt = ISO8601DateFormatter()
        fmt.formatOptions = [.withInternetDateTime]
        if let date = fmt.date(from: raw) { return date }
        fmt.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return fmt.date(from: raw)
    }

    /// Read the persisted head, if any. A malformed value counts as no
    /// head, which is the safe direction only because the legacy floor
    /// and the cached log still apply; the value is only ever written by
    /// `storeHead`.
    static func loadHead(defaults: UserDefaults = .standard) -> Head? {
        guard let raw = defaults.string(forKey: headDefaultsKey) else { return nil }
        let parts = raw.split(separator: ":", omittingEmptySubsequences: false)
        guard parts.count == 2, let seq = Int(parts[0]), seq >= 1,
              parts[1].count == 64,
              parts[1].utf8.allSatisfy({ ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) })
        else { return nil }
        return Head(seq: seq, lineSha256: String(parts[1]))
    }

    /// Remember `snapshot` as the accepted head. Never moves backwards.
    static func storeHead(_ snapshot: Snapshot, defaults: UserDefaults = .standard) {
        if let current = loadHead(defaults: defaults), current.seq > snapshot.headSeq { return }
        defaults.set("\(snapshot.headSeq):\(snapshot.headLineSha256)", forKey: headDefaultsKey)
        // The head supersedes the legacy `signed_at` floor.
        defaults.removeObject(forKey: watermarkDefaultsKey)
        if let sidecar = try? legacyWatermarkURL() { try? FileManager.default.removeItem(at: sidecar) }
    }

    /// Settles the legacy `signed_at` floor of older versions, once. The
    /// built-in log is the new floor: when it is at least as new as the old
    /// floor, it becomes the stored head and the old floor is deleted. When
    /// the old floor is newer (the device had fetched a log newer than this
    /// build), it stays until the first newer log is accepted.
    static func migrateLegacyWatermark(bundled: Snapshot?, defaults: UserDefaults = .standard) {
        guard let floor = loadWatermark(defaults: defaults),
              let bundled,
              let signed = parseSignedAt(bundled.headSignedAt),
              signed >= floor
        else { return }
        storeHead(bundled, defaults: defaults)
    }

    /// The legacy `signed_at` floor, if any. Prefers the UserDefaults
    /// value and falls back to the old Caches sidecar so the floor isn't
    /// lost across the update. `defaults` is injectable for tests.
    static func loadWatermark(defaults: UserDefaults = .standard) -> Date? {
        if let epoch = defaults.object(forKey: watermarkDefaultsKey) as? Double {
            return Date(timeIntervalSince1970: epoch)
        }
        guard let url = try? legacyWatermarkURL(),
              let data = try? Data(contentsOf: url),
              let text = String(data: data, encoding: .utf8),
              let epoch = TimeInterval(text.trimmingCharacters(in: .whitespacesAndNewlines))
        else { return nil }
        return Date(timeIntervalSince1970: epoch)
    }

    /// Persist `date` as the legacy floor. Only the tests write it now;
    /// the app removes it with the first accepted head.
    static func storeWatermark(_ date: Date, defaults: UserDefaults = .standard) {
        defaults.set(date.timeIntervalSince1970, forKey: watermarkDefaultsKey)
    }

    /// Pure rollback decision: may `snapshot` replace what the app has
    /// accepted so far? It must extend the remembered head (same line at
    /// that position, at least as long) and must not be older than the
    /// legacy floor. A log must also extend the log built into the app
    /// (`bundled`, nil when the build has none): a fetched or cached log
    /// that lacks a line of the built-in one is a rollback however validly
    /// the rest is signed.
    static func isAcceptable(_ snapshot: Snapshot, head: Head?, watermark: Date?, bundled: Snapshot? = nil) -> Bool {
        if let bundled, !snapshot.extends(headSeq: bundled.headSeq, headLineSha256: bundled.headLineSha256) {
            return false
        }
        if let head, !snapshot.extends(headSeq: head.seq, headLineSha256: head.lineSha256) {
            return false
        }
        if let watermark {
            guard let newest = parseSignedAt(snapshot.headSignedAt), newest >= watermark else { return false }
        }
        return true
    }

    /// Load and re-check the cached log. It is treated like a fresh
    /// download: it must evaluate and extend the remembered head, else it
    /// is deleted. Returns nil on first launch, a missing cache or any
    /// failure, which reads as "not yet fetched".
    static func loadCachedLog(
        keys: Keys? = TransparencyLogConfig.logKeys,
        cacheFile: URL? = nil,
        defaults: UserDefaults = .standard,
        bundled: Snapshot? = TransparencyLog.bundledSnapshot,
    ) -> Snapshot? {
        guard let keys,
              let url = cacheFile ?? (try? cacheURL()),
              let data = try? Data(contentsOf: url)
        else { return nil }
        if case .success(let snapshot) = evaluate(data, keys: keys),
           isAcceptable(snapshot, head: loadHead(defaults: defaults), watermark: loadWatermark(defaults: defaults), bundled: bundled)
        {
            return snapshot
        }
        try? FileManager.default.removeItem(at: url)
        return nil
    }

    /// Fetch the configured log URL, evaluate it and persist it to the
    /// on-disk cache. Returns the snapshot on success. Rejects (without
    /// overwriting the cache) a log that does not extend the one accepted
    /// before.
    ///
    /// `urlSession` is injectable for tests. Production callers
    /// pass `nil` and the session is built based on the URL host:
    ///
    ///   • `.onion` host → Tor SOCKS5 (default `OnionTrafficOnly`).
    ///   • Clearnet host → an isolated, cookie-less `ClearnetSession`.
    ///     The Tor daemon refuses clearnet via the SOCKS port at the
    ///     proxy layer (defence-in-depth in case RelayClient forgets to
    ///     dial an `.onion`), so a Tor-routed fetch of a github.com log
    ///     URL fails with "Refusing to connect to non-hidden-
    ///     service hostname." Until the operator ships an onion
    ///     mirror of the transparency log, we accept the IP-leak
    ///     trade-off for content-signed integrity. See
    ///     the threat-model doc, "Known limitations".
    static func fetchAndCache(
        from url: URL? = TransparencyLogConfig.logURL,
        urlSession: URLSession? = nil,
        keys: Keys? = TransparencyLogConfig.logKeys,
        cacheFile: URL? = nil,
        defaults: UserDefaults = .standard,
        bundled: Snapshot? = TransparencyLog.bundledSnapshot,
    ) async throws -> Snapshot {
        guard let url else { throw FetchError.urlNotConfigured }

        // Modest 30 s timeout. Transparency logs are NDJSON text
        // files in the hundreds of KB range at most; anything
        // slower than that is probably the wrong host.
        var request = URLRequest(url: url)
        request.timeoutInterval = 30
        request.cachePolicy = .reloadIgnoringLocalCacheData
        // No app name, build or system version in the request head.
        ClearnetSession.neutralize(&request)
        // Ask the host to answer 304 only when the log it would confirm is
        // still on disk and still acceptable: the cache lives in
        // `Library/Caches`, which iOS may empty, and a 304 without a log to
        // fall back on would leave the app with nothing newer than the
        // built-in one.
        let cached = loadCachedLog(keys: keys, cacheFile: cacheFile, defaults: defaults, bundled: bundled)
        if cached != nil, let etag = loadETag(defaults: defaults) {
            request.setValue(etag, forHTTPHeaderField: "If-None-Match")
        }

        let session: URLSession
        if let urlSession {
            session = urlSession
        } else if url.host?.hasSuffix(".onion") == true {
            // Onion target: route through Tor SOCKS so the relay
            // operator + every middle-man hop sees only "a Tor exit
            // fetched the log." The signed-entry chain protects
            // integrity end-to-end.
            do {
                session = try torSession()
            } catch let error as FetchError {
                throw error
            } catch {
                throw FetchError.http("Tor not ready: \(error.localizedDescription)")
            }
        } else {
            // Clearnet target: use an isolated, cookie-less session
            // rather than `URLSession.shared`. The Tor daemon's
            // `OnionTrafficOnly` flag (see
            // PizziniTor/TorController.makeConfiguration) refuses
            // clearnet on the SOCKS port outright, so trying Tor
            // here would produce a hard error. The IP-leak is
            // documented in the threat model; the isolated session
            // keeps this fetch unlinkable to the captive-portal probe
            // (no shared cookie jar — F-TOR-02).
            session = ClearnetSession.make()
        }
        // The body is read as a stream and abandoned the moment it passes
        // the limit `evaluate` enforces anyway, so a hostile or broken
        // host cannot make the app buffer an unbounded download before
        // any line is looked at.
        var data = Data()
        var responseETag: String?
        do {
            let (stream, response) = try await session.bytes(for: request)
            guard let http = response as? HTTPURLResponse else {
                throw FetchError.http("non-HTTP response")
            }
            if http.statusCode == 304, let cached, request.value(forHTTPHeaderField: "If-None-Match") != nil {
                return cached
            }
            guard (200...299).contains(http.statusCode) else {
                throw FetchError.http("HTTP \(http.statusCode)")
            }
            responseETag = http.value(forHTTPHeaderField: "ETag")
            if http.expectedContentLength > Int64(Limits.maxLogBytes) {
                throw FetchError.http("response too large")
            }
            for try await byte in stream {
                data.append(byte)
                if data.count > Limits.maxLogBytes {
                    throw FetchError.http("response too large")
                }
            }
        } catch let error as FetchError {
            throw error
        } catch {
            throw FetchError.http("network error: \(error.localizedDescription)")
        }

        guard let keys else { throw FetchError.empty }
        // Every line is checked once, inside `evaluate`, off the main actor.
        let outcome = await Task.detached(priority: .utility) { evaluate(data, keys: keys) }.value
        guard case .success(let snapshot) = outcome else { throw FetchError.empty }

        // Rollback defence: the new log must extend the one accepted
        // before. A truncated log, a replaced line or a log with a removed
        // revoke line fails here, however validly the rest is signed.
        guard isAcceptable(snapshot, head: loadHead(defaults: defaults), watermark: loadWatermark(defaults: defaults), bundled: bundled) else {
            throw FetchError.rollback
        }

        // Persist. Atomic write so a crash mid-write leaves the
        // old cache intact, not a half-truncated file.
        do {
            let target = try cacheFile ?? cacheURL()
            try data.write(to: target, options: [.atomic])
        } catch {
            throw FetchError.cache("write failed: \(error.localizedDescription)")
        }
        // Advance the remembered head only after the cache write
        // landed — if the write failed we did not actually accept
        // this log, so the head must not move.
        storeHead(snapshot, defaults: defaults)
        storeETag(responseETag, defaults: defaults)

        return snapshot
    }

    /// Build a `URLSession` that routes an onion-hosted transparency
    /// log request through Tor's local SOCKS5 port. The Tor daemon
    /// must be bootstrapped — this throws otherwise. The default
    /// GitHub-hosted log is clearnet and deliberately uses
    /// `URLSession.shared` above; an operator-provided onion mirror
    /// reaches this helper instead.
    ///
    /// The session is constructed on every fetch (rather than
    /// cached) so a Tor restart with a new SOCKS port — rare, but
    /// possible after a network swap — is automatically picked up
    /// without a stale-handle bug.
    ///
    /// **Embedded Arti has no TCP SOCKS port.** The Arti build exposes its
    /// proxy only as a Unix domain socket, and `URLSession` cannot use one
    /// (`connectionProxyDictionary` knows host and port only). Fetching an
    /// onion mirror over that socket would need a hand-written HTTP/1.1
    /// client over the SOCKS stream, which is out of proportion for a
    /// mirror that does not exist yet: the configured log URL is HTTPS on
    /// GitHub and never takes this path. So with Arti this throws a clear
    /// error (covered by `TransparencyLogTests`), and the log mirror
    /// support stays available in the C tor fallback build only.
    private static func torSession() throws -> URLSession {
        guard let port = TorController.shared.tcpSocksPort else {
            throw FetchError.http("onion log mirrors are not supported with the embedded Arti client")
        }
        let config = URLSessionConfiguration.ephemeral
        // `kCFNetworkProxies*` are macOS-only constants; on iOS the
        // same dictionary still works at runtime when we supply the
        // string keys directly. `URLSessionConfiguration` forwards
        // them to CFNetwork's stream layer, and the documented
        // SOCKS5 handshake fires on connect.
        config.connectionProxyDictionary = [
            "SOCKSEnable": 1,
            "SOCKSProxy": "127.0.0.1",
            "SOCKSPort": Int(port),
            "kCFStreamPropertySOCKSVersion": "kCFStreamSocketSOCKSVersion5",
        ]
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.urlCache = nil
        config.timeoutIntervalForRequest = 30
        config.timeoutIntervalForResource = 60
        return URLSession(configuration: config)
    }
}
