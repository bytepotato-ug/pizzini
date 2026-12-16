import Foundation

/// The log that ships inside the app, and how often the app may ask the
/// network for a newer one.
///
/// The app carries the log as it stood when the app was built
/// (`transparency-log.ndjson`, a resource of the app target). That copy is
/// the floor: it works without any network, a blocked or evicted download
/// cannot take it away, and a fetched log is only accepted when it extends
/// it. The fetch is therefore a refinement, and it is rare: one request a
/// day at most, with a neutral request head, so GitHub and the network see
/// no more than "a browser asked for this file today".
extension TransparencyLog {
    // MARK: Tuning

    /// Normal gap between two fetch attempts. The one number to change if
    /// the operator decides the app should ask more or less often (the
    /// stricter choice, never fetching, is `nil` in `fetchIfDue` callers).
    nonisolated static let fetchInterval: TimeInterval = 24 * 60 * 60

    /// Gap after an attempt that failed: soon enough to recover from a
    /// dropped connection, far enough apart not to become a beacon.
    nonisolated static let retryAfterFailureInterval: TimeInterval = 60 * 60

    /// Gap between fetches triggered by a built-in relay reporting a program
    /// the app does not know (a relay newer than the app's log).
    nonisolated static let unknownProgramFetchInterval: TimeInterval = 60 * 60

    /// Floor for the explicit "Refresh log" button: a tap is the user's own
    /// choice, but a held button must not hammer the host.
    nonisolated static let manualFetchInterval: TimeInterval = 60

    /// All keys this feature keeps in `UserDefaults` start with this. They
    /// hold only public values (a head of the public log, an ETag, times of
    /// fetch attempts); the duress wipe removes them anyway.
    nonisolated static let defaultsKeyPrefix = "pizzini.transparencyLog."
    nonisolated static let lastAttemptDefaultsKey = defaultsKeyPrefix + "lastAttempt"
    nonisolated static let lastAttemptFailedDefaultsKey = defaultsKeyPrefix + "lastAttemptFailed"
    nonisolated static let etagDefaultsKey = defaultsKeyPrefix + "etag"

    // MARK: Built-in log

    nonisolated static let bundledResourceName = "transparency-log"
    nonisolated static let bundledResourceExtension = "ndjson"

    /// The bytes of the log shipped in `bundle`, nil when the resource is
    /// missing or larger than the log limit.
    nonisolated static func bundledData(bundle: Bundle = .main) -> Data? {
        guard let url = bundle.url(forResource: bundledResourceName, withExtension: bundledResourceExtension),
              let data = try? Data(contentsOf: url),
              data.count <= Limits.maxLogBytes
        else { return nil }
        return data
    }

    /// The built-in log, evaluated once per process. Nil when the build has
    /// no usable log (the resource is missing, or its lines do not pass
    /// `evaluate`): the app then has no floor and judges every relay
    /// `unverifiable`, which is the fail-closed direction.
    nonisolated static let bundledSnapshot: Snapshot? = evaluateBundled(bundle: .main, keys: TransparencyLogConfig.logKeys)

    nonisolated static func evaluateBundled(bundle: Bundle, keys: Keys?) -> Snapshot? {
        guard let keys else { return nil }
        guard let data = bundledData(bundle: bundle) else {
            pzLog("[pizzini.translog] built-in log is missing")
            return nil
        }
        switch evaluate(data, keys: keys) {
        case .success(let snapshot):
            return snapshot
        case .failure(let error):
            pzLog("[pizzini.translog] built-in log rejected: \(error.code.rawValue) at line \(error.line)")
            return nil
        }
    }

    /// The state the app judges relays against: the accepted cached or
    /// fetched log when there is one (it always extends the built-in log),
    /// else the built-in log. Also settles the legacy `signed_at` floor of
    /// older versions, once.
    static func loadEffective(
        keys: Keys? = TransparencyLogConfig.logKeys,
        cacheFile: URL? = nil,
        defaults: UserDefaults = .standard,
        bundled: Snapshot? = TransparencyLog.bundledSnapshot,
    ) -> Snapshot? {
        migrateLegacyWatermark(bundled: bundled, defaults: defaults)
        return loadCachedLog(keys: keys, cacheFile: cacheFile, defaults: defaults, bundled: bundled) ?? bundled
    }

    // MARK: Fetch schedule

    /// Why a fetch is being asked for. The reason only changes how long the
    /// app waits since the last attempt.
    enum FetchReason: Sendable {
        /// A relay became ready (every connect asks, the schedule decides).
        case scheduled
        /// A built-in relay reported a program the effective log does not
        /// list, so a newer log may explain it.
        case unknownProgram
        /// The user tapped "Refresh log".
        case manual
    }

    enum FetchOutcome: Equatable, Sendable {
        /// The schedule says it is too early; no request was made.
        case notDue
        /// A request was made and the effective log is `snapshot` (also
        /// when the host answered 304 and nothing changed).
        case updated(Snapshot)
        case failed(FetchError)
    }

    /// Pure schedule decision. `lastAttempt` is the start of the previous
    /// attempt, successful or not. A time in the future (the clock was set
    /// back) counts as due, so a wrong clock cannot switch the fetch off.
    nonisolated static func isFetchDue(
        reason: FetchReason,
        now: Date,
        lastAttempt: Date?,
        lastAttemptFailed: Bool,
    ) -> Bool {
        guard let lastAttempt else { return true }
        let elapsed = now.timeIntervalSince(lastAttempt)
        if elapsed < 0 { return true }
        switch reason {
        case .scheduled:
            return elapsed >= (lastAttemptFailed ? retryAfterFailureInterval : fetchInterval)
        case .unknownProgram:
            return elapsed >= unknownProgramFetchInterval
        case .manual:
            return elapsed >= manualFetchInterval
        }
    }

    /// Fetches the log if the schedule allows it, otherwise does nothing.
    /// The attempt is recorded before the request starts (this runs on the
    /// main actor, so a second call before the first finishes sees it and
    /// stays quiet), and again with its result afterwards.
    ///
    /// `fetch` is injectable for tests; production uses `fetchAndCache`.
    static func fetchIfDue(
        reason: FetchReason = .scheduled,
        now: Date = Date(),
        defaults: UserDefaults = .standard,
        fetch: (() async throws -> Snapshot)? = nil,
    ) async -> FetchOutcome {
        guard TransparencyLogConfig.logURL != nil else { return .notDue }
        let last = defaults.object(forKey: lastAttemptDefaultsKey) as? Double
        guard isFetchDue(
            reason: reason,
            now: now,
            lastAttempt: last.map { Date(timeIntervalSince1970: $0) },
            lastAttemptFailed: defaults.bool(forKey: lastAttemptFailedDefaultsKey),
        ) else { return .notDue }

        defaults.set(now.timeIntervalSince1970, forKey: lastAttemptDefaultsKey)
        defaults.set(true, forKey: lastAttemptFailedDefaultsKey)
        do {
            let snapshot = try await (fetch ?? { try await fetchAndCache(defaults: defaults) })()
            defaults.set(false, forKey: lastAttemptFailedDefaultsKey)
            return .updated(snapshot)
        } catch let error as FetchError {
            return .failed(error)
        } catch {
            return .failed(.http(error.localizedDescription))
        }
    }

    // MARK: ETag

    /// An ETag is only ever echoed back, so accept nothing a header line
    /// could not carry: printable ASCII, bounded length.
    nonisolated static func isAcceptableETag(_ value: String) -> Bool {
        !value.isEmpty && value.utf8.count <= 256
            && value.utf8.allSatisfy { $0 >= 0x20 && $0 < 0x7F }
    }

    static func loadETag(defaults: UserDefaults = .standard) -> String? {
        guard let value = defaults.string(forKey: etagDefaultsKey), isAcceptableETag(value) else { return nil }
        return value
    }

    static func storeETag(_ value: String?, defaults: UserDefaults = .standard) {
        if let value, isAcceptableETag(value) {
            defaults.set(value, forKey: etagDefaultsKey)
        } else {
            defaults.removeObject(forKey: etagDefaultsKey)
        }
    }

    /// Removes every `UserDefaults` key of this feature. Used by the duress
    /// wipe so the surface after it does not depend on the sweep of the whole
    /// defaults domain.
    @discardableResult
    static func eraseDefaults(_ defaults: UserDefaults = .standard) -> Bool {
        for key in defaults.dictionaryRepresentation().keys where key.hasPrefix(defaultsKeyPrefix) {
            defaults.removeObject(forKey: key)
        }
        return !defaults.dictionaryRepresentation().keys.contains { $0.hasPrefix(defaultsKeyPrefix) }
    }
}
