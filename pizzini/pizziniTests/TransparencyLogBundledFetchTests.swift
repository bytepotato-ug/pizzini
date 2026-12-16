import Foundation
import Testing
@testable import pizzini

/// The log built into the app, the fetch schedule and the neutral request
/// head. The log format is covered by `TransparencyLogEvaluateTests`.
///
/// The first ten lines of `transparency-log.ndjson` are fixed for all time,
/// so the tests judge that prefix: it stays valid whatever lines the operator
/// appends later.
@Suite("TransparencyLog built-in log and fetch schedule", .serialized)
struct TransparencyLogBundledFetchTests {
    private static let repoRoot = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()

    private static let url = URL(string: "https://example.invalid/log.ndjson")!

    private static func realLines() throws -> [String] {
        let text = try String(contentsOf: repoRoot.appendingPathComponent("transparency-log.ndjson"), encoding: .utf8)
        return text.split(separator: "\n", omittingEmptySubsequences: true).map(String.init)
    }

    private static func log(first count: Int) throws -> Data {
        Data((try realLines().prefix(count).joined(separator: "\n") + "\n").utf8)
    }

    private static func snapshot(first count: Int) throws -> TransparencyLog.Snapshot {
        let keys = try #require(TransparencyLogConfig.logKeys)
        switch TransparencyLog.evaluate(try log(first: count), keys: keys) {
        case .success(let snapshot): return snapshot
        case .failure(let error):
            Issue.record("first \(count) lines rejected: \(error)")
            throw error
        }
    }

    private static func defaults() throws -> (UserDefaults, () -> Void) {
        let suite = "test-tl-sched-\(UUID().uuidString)"
        let d = try #require(UserDefaults(suiteName: suite))
        return (d, { d.removePersistentDomain(forName: suite) })
    }

    private static func tempCache() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("tl-\(UUID().uuidString).ndjson")
    }

    // MARK: the log inside the app

    @Test("the app bundle carries the log, byte for byte the file in the repository")
    func resourceIsInTheBundle() throws {
        let shipped = try #require(TransparencyLog.bundledData(bundle: .main))
        let source = try Data(contentsOf: Self.repoRoot.appendingPathComponent("transparency-log.ndjson"))
        #expect(shipped == source)
        // The bundled-resource name is the file the project links in.
        #expect(Bundle.main.url(forResource: "transparency-log", withExtension: "ndjson") != nil)
    }

    @Test("the project links the repository log into the app target as a resource")
    func projectLinksTheResource() throws {
        let pbx = try String(
            contentsOf: Self.repoRoot.appendingPathComponent("pizzini/pizzini.xcodeproj/project.pbxproj"),
            encoding: .utf8,
        )
        #expect(pbx.contains(#"path = "../transparency-log.ndjson""#))
        #expect(pbx.contains("transparency-log.ndjson in Resources"))
    }

    @MainActor
    @Test("without network and without cache the program of line 10 is verified")
    func builtInLogJudgesWithoutNetwork() throws {
        let prefix = try Self.snapshot(first: TransparencyLog.Limits.legacyLines)
        let (d, cleanup) = try Self.defaults()
        defer { cleanup() }
        let missingCache = Self.tempCache()

        let effective = try #require(TransparencyLog.loadEffective(cacheFile: missingCache, defaults: d, bundled: prefix))
        #expect(effective == prefix)
        let lastLine = try #require(Self.realLines().prefix(10).last)
        let hash = try #require(lastLine.range(of: #""binary_sha256":""#).map { range -> String in
            String(lastLine[range.upperBound...].prefix(64))
        })
        #expect(TransparencyLog.verdict(reportedSha256Hex: hash, snapshot: effective) == .verified)
        // Without any log the same hash would not be judged at all.
        #expect(TransparencyLog.verdict(reportedSha256Hex: hash, snapshot: nil) == .unverifiable)
    }

    @MainActor
    @Test("the shipped file evaluates through the resource path, at least its fixed ten lines")
    func shippedFileEvaluates() throws {
        let keys = try #require(TransparencyLogConfig.logKeys)
        let shipped = try #require(TransparencyLog.bundledData(bundle: .main))
        let lines = String(decoding: shipped, as: UTF8.self).split(separator: "\n", omittingEmptySubsequences: true)
        let prefix = Data((lines.prefix(10).joined(separator: "\n") + "\n").utf8)
        guard case .success(let snapshot) = TransparencyLog.evaluate(prefix, keys: keys) else {
            Issue.record("the first ten shipped lines are rejected")
            return
        }
        #expect(snapshot.headSeq == 10)
    }

    @MainActor
    @Test("a cached log that does not extend the built-in one is dropped, a longer one is kept")
    func cacheMustExtendTheBuiltInLog() throws {
        let prefix = try Self.snapshot(first: 10)
        let shorter = try Self.log(first: 9)
        let (d, cleanup) = try Self.defaults()
        defer { cleanup() }
        let cache = Self.tempCache()
        defer { try? FileManager.default.removeItem(at: cache) }

        try shorter.write(to: cache)
        #expect(TransparencyLog.loadEffective(cacheFile: cache, defaults: d, bundled: prefix) == prefix)
        #expect(!FileManager.default.fileExists(atPath: cache.path))

        try Self.log(first: 10).write(to: cache)
        #expect(TransparencyLog.loadEffective(cacheFile: cache, defaults: d, bundled: prefix) == prefix)
        #expect(FileManager.default.fileExists(atPath: cache.path))
    }

    @MainActor
    @Test("the legacy signed_at floor is read once and removed when the built-in log is as new")
    func legacyWatermarkIsSettledOnce() throws {
        let prefix = try Self.snapshot(first: 10)
        let signed = try #require(TransparencyLog.parseSignedAt(prefix.headSignedAt))

        let (older, cleanupOlder) = try Self.defaults()
        defer { cleanupOlder() }
        TransparencyLog.storeWatermark(signed.addingTimeInterval(-3600), defaults: older)
        _ = TransparencyLog.loadEffective(cacheFile: Self.tempCache(), defaults: older, bundled: prefix)
        #expect(older.object(forKey: "pizzini.transparencyLog.signedAtWatermark") == nil)
        #expect(TransparencyLog.loadHead(defaults: older)?.seq == prefix.headSeq)

        // A floor newer than the built-in log stays until a newer log is accepted.
        let (newer, cleanupNewer) = try Self.defaults()
        defer { cleanupNewer() }
        TransparencyLog.storeWatermark(signed.addingTimeInterval(3600), defaults: newer)
        _ = TransparencyLog.loadEffective(cacheFile: Self.tempCache(), defaults: newer, bundled: prefix)
        #expect(newer.object(forKey: "pizzini.transparencyLog.signedAtWatermark") != nil)
        #expect(TransparencyLog.loadHead(defaults: newer) == nil)
    }

    // MARK: schedule

    @Test("the schedule constants: one request a day, an hour after a failure")
    func scheduleConstants() {
        #expect(TransparencyLog.fetchInterval == 24 * 3600)
        #expect(TransparencyLog.retryAfterFailureInterval == 3600)
        #expect(TransparencyLog.unknownProgramFetchInterval == 3600)
    }

    @Test("isFetchDue decides by reason, by the last attempt and by its outcome")
    func dueTable() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        func due(_ reason: TransparencyLog.FetchReason, _ ago: TimeInterval?, failed: Bool = false) -> Bool {
            TransparencyLog.isFetchDue(
                reason: reason, now: now,
                lastAttempt: ago.map { now.addingTimeInterval(-$0) },
                lastAttemptFailed: failed,
            )
        }
        #expect(due(.scheduled, nil))
        #expect(!due(.scheduled, 23 * 3600))
        #expect(due(.scheduled, 24 * 3600))
        #expect(!due(.scheduled, 59 * 60, failed: true))
        #expect(due(.scheduled, 61 * 60, failed: true))
        #expect(!due(.unknownProgram, 30 * 60))
        #expect(due(.unknownProgram, 61 * 60))
        #expect(!due(.manual, 30))
        #expect(due(.manual, 61))
        // A clock set back must not switch the fetch off.
        #expect(due(.scheduled, -7200))
    }

    @MainActor
    @Test("two calls within 24 hours make one request, a call after 25 hours the next")
    func oneRequestPerDay() async throws {
        let prefix = try Self.snapshot(first: 10)
        let (d, cleanup) = try Self.defaults()
        defer { cleanup() }
        let cache = Self.tempCache()
        defer { try? FileManager.default.removeItem(at: cache) }
        StubServer.reset(body: try Self.log(first: 10), etag: "\"v1\"")
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)

        func call(at time: Date) async -> TransparencyLog.FetchOutcome {
            await TransparencyLog.fetchIfDue(now: time, defaults: d) {
                try await TransparencyLog.fetchAndCache(
                    from: Self.url, urlSession: StubServer.session(), cacheFile: cache, defaults: d, bundled: prefix,
                )
            }
        }

        guard case .updated = await call(at: t0) else { Issue.record("first call must fetch"); return }
        #expect(StubServer.requests.count == 1)
        #expect(await call(at: t0.addingTimeInterval(60)) == .notDue)
        #expect(await call(at: t0.addingTimeInterval(23 * 3600)) == .notDue)
        #expect(StubServer.requests.count == 1)

        guard case .updated = await call(at: t0.addingTimeInterval(25 * 3600)) else {
            Issue.record("a call after 25 hours must fetch"); return
        }
        #expect(StubServer.requests.count == 2)
    }

    @MainActor
    @Test("a failed attempt is retried after an hour, not at the next connect")
    func failureRetriesAfterAnHour() async throws {
        let (d, cleanup) = try Self.defaults()
        defer { cleanup() }
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        var calls = 0
        func call(at time: Date) async -> TransparencyLog.FetchOutcome {
            await TransparencyLog.fetchIfDue(now: time, defaults: d) {
                calls += 1
                throw TransparencyLog.FetchError.http("down")
            }
        }
        #expect(await call(at: t0) == .failed(.http("down")))
        #expect(await call(at: t0.addingTimeInterval(1800)) == .notDue)
        #expect(await call(at: t0.addingTimeInterval(3700)) == .failed(.http("down")))
        #expect(calls == 2)
    }

    // MARK: request head, ETag, rollback

    @MainActor
    @Test("the request head is neutral, carries no cookie, and echoes the ETag after the first success")
    func headAndETag() async throws {
        let prefix = try Self.snapshot(first: 10)
        let (d, cleanup) = try Self.defaults()
        defer { cleanup() }
        let cache = Self.tempCache()
        defer { try? FileManager.default.removeItem(at: cache) }
        StubServer.reset(body: try Self.log(first: 10), etag: "\"v1\"")

        let first = try await TransparencyLog.fetchAndCache(
            from: Self.url, urlSession: StubServer.session(), cacheFile: cache, defaults: d, bundled: prefix,
        )
        let head1 = try #require(StubServer.requests.first)
        #expect(head1.value(forHTTPHeaderField: "User-Agent") == "Mozilla/5.0")
        #expect(head1.value(forHTTPHeaderField: "Accept-Language") == "en")
        #expect(head1.value(forHTTPHeaderField: "Cookie") == nil)
        #expect(head1.value(forHTTPHeaderField: "If-None-Match") == nil)
        #expect(!head1.httpShouldHandleCookies)

        // The host now answers 304 to the stored validator.
        StubServer.answerNotModified = true
        let second = try await TransparencyLog.fetchAndCache(
            from: Self.url, urlSession: StubServer.session(), cacheFile: cache, defaults: d, bundled: prefix,
        )
        let head2 = try #require(StubServer.requests.last)
        #expect(head2.value(forHTTPHeaderField: "If-None-Match") == "\"v1\"")
        #expect(head2.value(forHTTPHeaderField: "User-Agent") == "Mozilla/5.0")
        #expect(second == first)

        // The cache was emptied by the system: no validator may be sent,
        // otherwise a 304 would leave the app without the log it confirms.
        try FileManager.default.removeItem(at: cache)
        StubServer.answerNotModified = false
        _ = try await TransparencyLog.fetchAndCache(
            from: Self.url, urlSession: StubServer.session(), cacheFile: cache, defaults: d, bundled: prefix,
        )
        #expect(StubServer.requests.last?.value(forHTTPHeaderField: "If-None-Match") == nil)
    }

    @MainActor
    @Test("a 304 without a validator that was sent is an error, not an update")
    func unsolicitedNotModifiedIsAnError() async throws {
        let prefix = try Self.snapshot(first: 10)
        let (d, cleanup) = try Self.defaults()
        defer { cleanup() }
        let cache = Self.tempCache()
        StubServer.reset(body: Data(), etag: nil)
        StubServer.answerNotModified = true
        await #expect(throws: TransparencyLog.FetchError.http("HTTP 304")) {
            _ = try await TransparencyLog.fetchAndCache(
                from: Self.url, urlSession: StubServer.session(), cacheFile: cache, defaults: d, bundled: prefix,
            )
        }
        #expect(!FileManager.default.fileExists(atPath: cache.path))
    }

    @MainActor
    @Test("a fetched log without a line of the built-in log is a rollback and leaves the cache alone")
    func fetchedLogMustExtendTheBuiltInLog() async throws {
        let prefix = try Self.snapshot(first: 10)
        let (d, cleanup) = try Self.defaults()
        defer { cleanup() }
        let cache = Self.tempCache()
        defer { try? FileManager.default.removeItem(at: cache) }
        let original = try Self.log(first: 10)
        try original.write(to: cache)
        StubServer.reset(body: try Self.log(first: 9), etag: "\"old\"")

        await #expect(throws: TransparencyLog.FetchError.rollback) {
            _ = try await TransparencyLog.fetchAndCache(
                from: Self.url, urlSession: StubServer.session(), cacheFile: cache, defaults: d, bundled: prefix,
            )
        }
        #expect(try Data(contentsOf: cache) == original)
        #expect(TransparencyLog.loadETag(defaults: d) == nil)
        #expect(TransparencyLog.loadHead(defaults: d) == nil)
    }

    @Test("an ETag is stored only when a header line can carry it")
    func etagValidation() throws {
        let (d, cleanup) = try Self.defaults()
        defer { cleanup() }
        TransparencyLog.storeETag("W/\"abc\"", defaults: d)
        #expect(TransparencyLog.loadETag(defaults: d) == "W/\"abc\"")
        TransparencyLog.storeETag("bad\r\nX: y", defaults: d)
        #expect(TransparencyLog.loadETag(defaults: d) == nil)
        TransparencyLog.storeETag(String(repeating: "a", count: 257), defaults: d)
        #expect(TransparencyLog.loadETag(defaults: d) == nil)
    }

    // MARK: neutral head of the clearnet exceptions

    @Test("every clearnet session carries the neutral head by default")
    func sessionConfigurationIsNeutral() {
        let headers = ClearnetSession.isolatedConfiguration().httpAdditionalHeaders as? [String: String]
        #expect(headers?["User-Agent"] == "Mozilla/5.0")
        #expect(headers?["Accept-Language"] == "en")
        #expect(ClearnetSession.isolatedConfiguration().httpShouldSetCookies == false)
    }

    @MainActor
    @Test("the captive-portal probe sends the neutral head")
    func probeSendsTheNeutralHead() async throws {
        StubServer.reset(body: Data("<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>".utf8), etag: nil)
        _ = await CaptivePortalProbe.run(session: StubServer.session())
        let head = try #require(StubServer.requests.first)
        #expect(head.url == CaptivePortalProbe.probeURL)
        #expect(head.value(forHTTPHeaderField: "User-Agent") == "Mozilla/5.0")
        #expect(head.value(forHTTPHeaderField: "Accept-Language") == "en")
        #expect(head.value(forHTTPHeaderField: "Cookie") == nil)
    }

    // MARK: wipe and wiring

    @MainActor
    @Test("the wipe removes every key of the log from the defaults and nothing else")
    func wipeRemovesTheKeys() throws {
        let (d, cleanup) = try Self.defaults()
        defer { cleanup() }
        let caches = FileManager.default.temporaryDirectory.appendingPathComponent("tl-wipe-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: caches, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: caches) }
        d.set("3:" + String(repeating: "a", count: 64), forKey: "pizzini.transparencyLog.head")
        d.set("\"v1\"", forKey: TransparencyLog.etagDefaultsKey)
        d.set(1.0, forKey: TransparencyLog.lastAttemptDefaultsKey)
        d.set(true, forKey: TransparencyLog.lastAttemptFailedDefaultsKey)
        d.set("kept", forKey: "pizzini.somethingElse")

        #expect(TransparencyLog.eraseCache(cachesDirectory: caches, defaults: d))
        let left = d.dictionaryRepresentation().keys.filter { $0.hasPrefix("pizzini.transparencyLog.") }
        #expect(left.isEmpty)
        #expect(d.string(forKey: "pizzini.somethingElse") == "kept")
    }

    @Test("the connect path and the button go through the schedule, not through a direct fetch")
    func callersUseTheSchedule() throws {
        let store = try String(
            contentsOf: Self.repoRoot.appendingPathComponent("pizzini/pizzini/ChatStore.swift"), encoding: .utf8,
        )
        #expect(!store.contains("TransparencyLog.fetchAndCache("))
        #expect(store.contains("TransparencyLog.fetchIfDue(reason: reason)"))
        #expect(store.contains("TransparencyLog.loadEffective()"))
        let probe = try String(
            contentsOf: Self.repoRoot.appendingPathComponent("pizzini/pizzini/CaptivePortalProbe.swift"), encoding: .utf8,
        )
        #expect(probe.contains("ClearnetSession.neutralize(&request)"))
    }
}

/// A local stand-in for the log host: records every request it receives and
/// answers from a fixed body, with an optional ETag or a 304.
private final class StubServer: URLProtocol, @unchecked Sendable {
    nonisolated(unsafe) static var body = Data()
    nonisolated(unsafe) static var etag: String?
    nonisolated(unsafe) static var answerNotModified = false
    nonisolated(unsafe) static var requests: [URLRequest] = []

    static func reset(body: Data, etag: String?) {
        self.body = body
        self.etag = etag
        answerNotModified = false
        requests = []
    }

    static func session() -> URLSession {
        let config = ClearnetSession.isolatedConfiguration()
        config.protocolClasses = [StubServer.self]
        return URLSession(configuration: config)
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        Self.requests.append(request)
        var headers: [String: String] = [:]
        if let etag = Self.etag { headers["ETag"] = etag }
        let status = Self.answerNotModified ? 304 : 200
        let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: headers)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        if status == 200 { client?.urlProtocol(self, didLoad: Self.body) }
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}
