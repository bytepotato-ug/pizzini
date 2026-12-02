import CryptoKit
import Foundation
import PizziniCryptoCore
import PizziniTor

/// Client-side parser + verifier for the
/// operator-signed transparency log of relay binary deploys.
///
/// **The trust chain end-to-end:**
///
///   1. Pizzini is open source (AGPL).
///   2. `scripts/build-relay-release.sh` produces a deterministic
///      binary and prints `{git_sha, binary_sha256, binary_size}`.
///   3. The operator signs that JSON twice, with an offline Ed25519
///      key and an offline SLH-DSA-SHA2-128s key, via
///      `scripts/sign-transparency-entry.sh` and appends the signed
///      entry to a public log file (NDJSON).
///   4. The relay's `STATUS_RESPONSE` frame reports the SHA-256 of
///      `/proc/self/exe` at runtime (already
///      shipped).
///   5. This module fetches/loads the log, verifies both signatures
///      of every entry against the operator's pinned public keys
///      (`TransparencyLogConfig.operatorVerifyKey` and
///      `operatorPQVerifyKey`), and exposes a
///      `contains(binarySha256:)` predicate the
///      `RelayAttestationView` uses to colour the UI green/red.
///
/// **What this defends against**: an operator with their relay
/// host compromised cannot make the running binary look
/// legitimate to clients — to do so they would need access to
/// the offline-stored operator signing key. Even a malicious
/// operator can't backdate signatures (each entry carries a
/// `signed_at` timestamp covered by the signature). On top of
/// that, `fetchAndCache` enforces monotonic ordering: it persists
/// the highest `signed_at` it has ever observed and rejects a
/// fetched log whose maximum `signed_at` regresses — so an
/// attacker who serves a strictly-older but otherwise-valid log
/// slice (same SHAs, same count, older timestamps) is caught even
/// though the count-based rollback guard would not see it.
///
/// **What this does NOT defend against**: an attacker who
/// exfiltrates the operator's signing key. Defence-in-depth
/// recommendations live in `scripts/generate-operator-key.sh`'s
/// header comments (offline key generation, two-factor controls,
/// rotation plan).
enum TransparencyLog {
    /// One entry — the structured `{git_sha, binary_sha256, ...}`
    /// JSON line produced by `scripts/build-relay-release.sh`,
    /// before the signature wrapper is layered on top.
    struct Entry: Equatable, Sendable {
        let gitSha: String
        let binarySha256Hex: String
        let binarySize: Int
        /// Canonical bytes the signature was computed over —
        /// `compact-jq(entry)`. Stored alongside the decoded
        /// fields so verification can replay the exact input
        /// bytes the signer fed to openssl, byte-for-byte.
        let canonicalJSON: Data
    }

    /// One signed log line. `entry.canonicalJSON || "\n" || signedAt`
    /// is the message the Ed25519 signature covers. See
    /// `scripts/sign-transparency-entry.sh` for the producer side.
    struct SignedEntry: Equatable, Sendable {
        let entry: Entry
        let signedAt: String
        let signatureBase64: String
        /// SLH-DSA-SHA2-128s signature over the same bytes as the
        /// Ed25519 one (`sig_slh_dsa_b64`), FIPS 205 context
        /// `TransparencyLogConfig.pqSignatureContext`. Required since
        /// 2026-12-01; nil only in logs from before then, and such an
        /// entry does not verify.
        var pqSignatureBase64: String? = nil
    }

    /// Verification outcomes. Cases ordered by severity for tests
    /// that want "must be at most X" assertions.
    enum VerificationResult: Sendable, Equatable {
        /// Entry validates against the pinned operator key.
        case valid
        /// Entry's JSON was malformed (missing fields, wrong shape).
        case malformedEntry(String)
        /// Signature failed cryptographic verification (either of the
        /// two).
        case badSignature
        /// The entry has no SLH-DSA signature. Both signatures are
        /// required, so this is a verification failure, kept apart from
        /// `badSignature` so the UI can name it.
        case pqSignatureMissing
        /// `TransparencyLogConfig.operatorVerifyKey` is unset.
        /// Treated as a verification failure so an unconfigured
        /// app doesn't accidentally show "verified" for entries
        /// it can't actually check.
        case operatorKeyMissing
    }

    /// Parse a single signed-entry JSON object. Returns nil for
    /// malformed input; pair with `verify` for full validation.
    static func parseSignedEntry(_ json: Data) -> SignedEntry? {
        guard let raw = try? JSONSerialization.jsonObject(with: json) as? [String: Any] else {
            return nil
        }
        guard let entryDict = raw["entry"] as? [String: Any],
              let signedAt = raw["signed_at"] as? String,
              let sig = raw["sig_b64"] as? String
        else { return nil }
        guard let entry = decodeEntry(entryDict) else { return nil }
        return SignedEntry(
            entry: entry,
            signedAt: signedAt,
            signatureBase64: sig,
            pqSignatureBase64: raw["sig_slh_dsa_b64"] as? String,
        )
    }

    /// Parse an NDJSON-style log (one signed entry per line,
    /// blank lines ignored). Lines that don't parse are dropped
    /// with an NSLog diagnostic and don't fail the whole load —
    /// future format additions shouldn't brick an old client.
    static func parseLog(_ data: Data) -> [SignedEntry] {
        var entries: [SignedEntry] = []
        var lineStart = data.startIndex
        var i = data.startIndex
        while i < data.endIndex {
            if data[i] == 0x0A {  // newline
                let line = data[lineStart..<i]
                if !line.isEmpty,
                   let entry = parseSignedEntry(Data(line))
                {
                    entries.append(entry)
                }
                lineStart = data.index(after: i)
            }
            i = data.index(after: i)
        }
        // Last line might not have a trailing newline.
        if lineStart < data.endIndex {
            let line = data[lineStart..<data.endIndex]
            if let entry = parseSignedEntry(Data(line)) {
                entries.append(entry)
            }
        }
        return entries
    }

    /// Verify one signed entry against both pinned operator keys.
    /// Both signatures cover `canonicalJSON || "\n" || signedAt`, the
    /// exact byte pattern the signer assembled in
    /// `sign-transparency-entry.sh`. `.valid` needs the Ed25519
    /// signature AND the SLH-DSA-SHA2-128s signature to verify: a
    /// forger would have to break elliptic curves and SHA-256 at once
    /// (ROADMAP Phase 1, item 2).
    static func verify(_ signed: SignedEntry) -> VerificationResult {
        guard let publicKey = TransparencyLogConfig.operatorVerifyKey,
              let pqPublicKey = TransparencyLogConfig.operatorPQVerifyKey
        else {
            return .operatorKeyMissing
        }
        guard let sig = Data(base64Encoded: signed.signatureBase64) else {
            return .badSignature
        }
        var input = signed.entry.canonicalJSON
        input.append(0x0A) // newline separator, see signer script
        input.append(contentsOf: signed.signedAt.utf8)
        guard publicKey.isValidSignature(sig, for: input) else { return .badSignature }

        guard let pqB64 = signed.pqSignatureBase64, !pqB64.isEmpty else {
            return .pqSignatureMissing
        }
        guard let pqSig = Data(base64Encoded: pqB64),
              let ok = try? Session.verifySlhDsaSha2_128s(
                  publicKey: pqPublicKey,
                  context: TransparencyLogConfig.pqSignatureContext,
                  message: input,
                  signature: pqSig,
              ),
              ok
        else { return .badSignature }
        return .valid
    }

    /// Convenience: does `log` contain any verified entry whose
    /// `binarySha256Hex` matches `sha256Hex`? Case-insensitive on
    /// the hex compare so a relay reporting upper-case or the log
    /// containing lower-case don't accidentally miss each other.
    static func contains(binarySha256Hex sha256Hex: String, in log: [SignedEntry]) -> Bool {
        let needle = sha256Hex.lowercased()
        return log.contains { entry in
            guard verify(entry) == .valid else { return false }
            return entry.entry.binarySha256Hex.lowercased() == needle
        }
    }

    // MARK: - private

    private static func decodeEntry(_ dict: [String: Any]) -> Entry? {
        guard let gitSha = dict["git_sha"] as? String,
              let sha = dict["binary_sha256"] as? String,
              let size = (dict["binary_size"] as? Int)
                ?? (dict["binary_size"] as? Double).map({ Int($0) })
        else { return nil }
        // Re-serialise the entry dict in canonical (sorted-keys,
        // compact) form so the signature input matches what
        // `sign-transparency-entry.sh` produced via `jq -cS`. We
        // can't reuse the input bytes directly because
        // `JSONSerialization` doesn't preserve the original
        // ordering — we have to canonicalise ourselves to be
        // sure.
        guard let canonical = canonicalJSON(dict) else { return nil }
        return Entry(
            gitSha: gitSha,
            binarySha256Hex: sha,
            binarySize: size,
            canonicalJSON: canonical
        )
    }

    /// Sorted-keys, no-whitespace JSON serialisation matching
    /// `jq -cS`. JSONSerialization's `.sortedKeys` option gives
    /// us this directly when `.withoutEscapingSlashes` is added
    /// (`/` would otherwise be escaped to `\/` on older runtimes;
    /// jq doesn't escape it, so we must match).
    private static func canonicalJSON(_ value: Any) -> Data? {
        guard JSONSerialization.isValidJSONObject(value) else { return nil }
        let options: JSONSerialization.WritingOptions = [
            .sortedKeys,
            .withoutEscapingSlashes,
        ]
        return try? JSONSerialization.data(withJSONObject: value, options: options)
    }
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
    /// the verifier propagates this to
    /// `VerificationResult.operatorKeyMissing` so the UI can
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
        /// Body downloaded but produced zero valid signed entries
        /// (parse / signature errors only). Treated separately
        /// from `http` because the network worked; the data did
        /// not.
        case empty
        /// **Rollback defence.** Newly-fetched log has fewer
        /// VALID entries than the previously-cached one, OR is
        /// missing a previously-known SHA. Returned by
        /// `fetchAndCache` so the host can surface a stronger
        /// warning than a normal load failure ("an attacker may
        /// be feeding you a stale log").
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

    /// Load the cached log from disk, if any. Returns an empty
    /// array on first launch / missing cache / parse failure —
    /// the caller can immediately call `fetchAndCache` to
    /// repopulate, and rendering an empty log is the same as
    /// "not yet fetched" semantically.
    static func loadCachedLog() -> [SignedEntry] {
        guard let url = try? cacheURL(),
              let data = try? Data(contentsOf: url)
        else { return [] }
        return parseLog(data)
    }

    /// UserDefaults key holding the highest `signed_at` ever observed
    /// across every fetched log, as a `timeIntervalSince1970` Double.
    /// Stored in UserDefaults — NOT the evictable `Library/Caches` dir —
    /// so iOS reclaiming disk space can't silently reset the rollback
    /// floor (F-TL-03). The floor must be at least as durable as the
    /// decision it gates; the log cache itself stays in Caches because
    /// it is re-fetchable, but the rollback floor is not.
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
    /// unparseable value — a log whose newest entry has an
    /// unparseable timestamp cannot be monotonicity-checked, which
    /// `fetchAndCache` treats as a hard reject (fail-closed).
    static func parseSignedAt(_ raw: String) -> Date? {
        // Whole-second UTC is what the current signer emits
        // (sign-transparency-entry.sh). Accept fractional seconds too so
        // a future signer that emits e.g. `…:16.123Z` doesn't make
        // `maxSignedAt` nil and brick refresh fail-closed (F-TL-07) —
        // `.withFractionalSeconds` parses ONLY the fractional form, so we
        // try the plain form first and fall back.
        let fmt = ISO8601DateFormatter()
        fmt.formatOptions = [.withInternetDateTime]
        if let date = fmt.date(from: raw) { return date }
        fmt.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return fmt.date(from: raw)
    }

    /// Highest `signed_at` across `log`'s VALID entries, or nil if
    /// the log has no valid entries or none with a parseable
    /// timestamp.
    private static func maxSignedAt(in log: [SignedEntry]) -> Date? {
        log.compactMap { entry -> Date? in
            guard verify(entry) == .valid else { return nil }
            return parseSignedAt(entry.signedAt)
        }.max()
    }

    /// Read the persisted high-water `signed_at`, if any. Prefers the
    /// durable UserDefaults value; on first run after the F-TL-03
    /// upgrade it falls back to (migrates from) the legacy Caches
    /// sidecar so the floor isn't momentarily lost across the update.
    /// `defaults` is injectable for tests.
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

    /// Persist `date` as the new high-water `signed_at` in the durable
    /// (non-evictable) store. `defaults` is injectable for tests.
    static func storeWatermark(_ date: Date, defaults: UserDefaults = .standard) {
        defaults.set(date.timeIntervalSince1970, forKey: watermarkDefaultsKey)
    }

    /// Count entries in `log` whose signature passes against the
    /// configured operator key. Used by the rollback guard +
    /// returned to the host so the UI can render
    /// "N verified entries". Linear in `log.count` × Ed25519
    /// verify cost (~30 µs each) — fine for the realistic log
    /// size of dozens of entries.
    static func verifiedCount(in log: [SignedEntry]) -> Int {
        log.filter { verify($0) == .valid }.count
    }

    /// Fetch the configured log URL, parse, and persist to the
    /// on-disk cache. Returns the loaded entries on success.
    /// Rejects (without overwriting the cache) if the new log
    /// represents a rollback vs the existing cache.
    ///
    /// `urlSession` is injectable for tests. Production callers
    /// pass `nil` and the session is built based on the URL host:
    ///
    ///   • `.onion` host → Tor SOCKS5 (default `OnionTrafficOnly`).
    ///   • Clearnet host → `URLSession.shared`. The Tor daemon
    ///     refuses clearnet via the SOCKS port at the proxy layer
    ///     (defence-in-depth in case RelayClient forgets to dial
    ///     an `.onion`), so a Tor-routed fetch of a github.com log
    ///     URL fails with "Refusing to connect to non-hidden-
    ///     service hostname." Until the operator ships an onion
    ///     mirror of the transparency log, we accept the IP-leak
    ///     trade-off for content-signed integrity. See
    ///     the threat-model doc, "Known limitations".
    static func fetchAndCache(
        from url: URL? = TransparencyLogConfig.logURL,
        urlSession: URLSession? = nil,
    ) async throws -> [SignedEntry] {
        guard let url else { throw FetchError.urlNotConfigured }

        // Modest 30 s timeout. Transparency logs are NDJSON text
        // files in the hundreds of KB range at most; anything
        // slower than that is probably the wrong host.
        var request = URLRequest(url: url)
        request.timeoutInterval = 30
        request.cachePolicy = .reloadIgnoringLocalCacheData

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
        let (data, response): (Data, URLResponse)
        do {
            (data, response) = try await session.data(for: request)
        } catch {
            throw FetchError.http("network error: \(error.localizedDescription)")
        }
        guard let http = response as? HTTPURLResponse else {
            throw FetchError.http("non-HTTP response")
        }
        guard (200...299).contains(http.statusCode) else {
            throw FetchError.http("HTTP \(http.statusCode)")
        }

        let entries = parseLog(data)
        guard !entries.isEmpty else { throw FetchError.empty }
        let validEntries = entries.filter { verify($0) == .valid }
        guard !validEntries.isEmpty else { throw FetchError.empty }

        // Rollback defence. If we've previously cached a log
        // with N valid entries, refuse to overwrite with a log
        // that has fewer than N — this catches an attacker
        // serving a truncated / older version of the log to
        // make a tampered binary "fit" by claiming the
        // operator's matching entry hadn't been published yet.
        //
        // Note: monotonicity-by-count is a coarse check. A
        // future improvement is monotonicity-by-content: refuse
        // to overwrite if ANY previously-cached valid SHA is
        // absent from the new log. We do that here too — it
        // catches the case where the attacker replaces (not
        // truncates) the log.
        let cached = loadCachedLog()
        let cachedValid = cached.filter { verify($0) == .valid }
        if !cachedValid.isEmpty {
            if validEntries.count < cachedValid.count {
                throw FetchError.rollback
            }
            let newShas = Set(validEntries.map { $0.entry.binarySha256Hex.lowercased() })
            let missing = cachedValid
                .map { $0.entry.binarySha256Hex.lowercased() }
                .first(where: { !newShas.contains($0) })
            if missing != nil {
                throw FetchError.rollback
            }
        }

        // Monotonic-timestamp rollback defence. The count + missing-SHA
        // guard above does not catch an attacker who serves a
        // strictly-older but otherwise-valid log slice — same count,
        // same SHAs, older `signed_at` values. Persist the highest
        // `signed_at` ever observed and refuse a fetched log whose
        // newest valid entry's `signed_at` regresses below it. A log
        // whose newest entry has an unparseable timestamp cannot be
        // checked, so it is rejected (fail-closed) rather than
        // accepted unchecked.
        guard let newMax = maxSignedAt(in: entries) else {
            throw FetchError.rollback
        }
        if let watermark = loadWatermark(), newMax < watermark {
            throw FetchError.rollback
        }

        // Persist. Atomic write so a crash mid-write leaves the
        // old cache intact, not a half-truncated file.
        do {
            let target = try cacheURL()
            try data.write(to: target, options: [.atomic])
        } catch {
            throw FetchError.cache("write failed: \(error.localizedDescription)")
        }
        // Advance the high-water mark only after the cache write
        // landed — if the write failed we did not actually accept
        // this log, so the watermark must not move.
        storeWatermark(newMax)

        return entries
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
