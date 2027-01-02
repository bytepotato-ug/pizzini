import Foundation
import Testing
import PizziniTor
@testable import pizzini

/// Fetch, cache and floor handling around the transparency log. The log
/// format itself is covered by `TransparencyLogEvaluateTests`.

@Suite("TransparencyLog fetch and floors", .serialized)
struct TransparencyLogTests {
    @Test("FetchError surfaces urlNotConfigured when nil URL passed")
    func urlNotConfiguredError() async {
        await #expect(throws: TransparencyLog.FetchError.self) {
            _ = try await TransparencyLog.fetchAndCache(from: nil)
        }
    }

    @MainActor
    @Test("an onion log URL fails closed with a clear error when Tor has no TCP SOCKS port (Arti)")
    func onionMirrorFailsClosedWithoutTcpProxy() async {
        // Embedded Arti exposes its SOCKS proxy only as a Unix socket,
        // which URLSession cannot use; the C tor fallback build has a
        // loopback port and takes the old path, so there is nothing to
        // assert there.
        guard TorController.shared.tcpSocksPort == nil else { return }
        let onion = URL(string: "http://\(String(repeating: "a", count: 56)).onion/log.ndjson")!
        do {
            _ = try await TransparencyLog.fetchAndCache(from: onion)
            Issue.record("expected a FetchError")
        } catch let error as TransparencyLog.FetchError {
            #expect(error == .http("onion log mirrors are not supported with the embedded Arti client"))
        } catch {
            Issue.record("unexpected error \(error)")
        }
    }

    @Test("parseSignedAt accepts both whole-second and fractional-second UTC")
    func parseSignedAtBothForms() {
        // Current signer emits whole-second; a future one may emit
        // fractional. Both must parse, else maxSignedAt goes nil and
        // refresh bricks fail-closed (F-TL-07).
        #expect(TransparencyLog.parseSignedAt("2026-05-13T09:56:16Z") != nil)
        #expect(TransparencyLog.parseSignedAt("2026-05-13T09:56:16.123Z") != nil)
        #expect(TransparencyLog.parseSignedAt("not-a-timestamp") == nil)
    }

    @Test("rollback watermark persists in a durable (non-evictable) store")
    func watermarkDurableRoundTrip() throws {
        // F-TL-03: the watermark lives in UserDefaults, not Caches, so
        // disk-pressure eviction can't reset the rollback floor. Use a
        // throwaway suite so the test never touches the real defaults.
        let suite = "test-watermark-\(UUID().uuidString)"
        let d = try #require(UserDefaults(suiteName: suite))
        defer { d.removePersistentDomain(forName: suite) }

        let t1 = Date(timeIntervalSince1970: 1_700_000_000)
        TransparencyLog.storeWatermark(t1, defaults: d)
        let loaded = try #require(TransparencyLog.loadWatermark(defaults: d))
        #expect(abs(loaded.timeIntervalSince1970 - t1.timeIntervalSince1970) < 0.001)

        // Survives a fresh handle on the same suite (≈ process restart):
        // proves the value is persisted, not held only in memory.
        let d2 = try #require(UserDefaults(suiteName: suite))
        let reloaded = try #require(TransparencyLog.loadWatermark(defaults: d2))
        #expect(abs(reloaded.timeIntervalSince1970 - t1.timeIntervalSince1970) < 0.001)

        // A newer watermark overwrites the floor.
        let t2 = Date(timeIntervalSince1970: 1_800_000_000)
        TransparencyLog.storeWatermark(t2, defaults: d)
        let bumped = try #require(TransparencyLog.loadWatermark(defaults: d))
        #expect(abs(bumped.timeIntervalSince1970 - t2.timeIntervalSince1970) < 0.001)
    }

    // MARK: rollback of the fetched log

    /// A session whose answers the test decides, without a network.
    private final class StubProtocol: URLProtocol {
        nonisolated(unsafe) static var body = Data()
        override class func canInit(with request: URLRequest) -> Bool { true }
        override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
        override func startLoading() {
            let response = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: Self.body)
            client?.urlProtocolDidFinishLoading(self)
        }
        override func stopLoading() {}
    }

    private static func stubSession() -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [StubProtocol.self]
        return URLSession(configuration: config)
    }

    @MainActor
    @Test("a fetched log must extend the accepted one: a shorter, still valid log is a rollback")
    func shorterLogIsRollback() async throws {
        let repoRoot = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let full = try Data(contentsOf: repoRoot.appendingPathComponent("transparency-log.ndjson"))
        let lines = try #require(String(data: full, encoding: .utf8))
            .split(separator: "\n", omittingEmptySubsequences: true).map(String.init)
        try #require(lines.count >= 10)
        let shorter = Data((lines.dropLast().joined(separator: "\n") + "\n").utf8)

        let suite = "test-head-\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let cache = FileManager.default.temporaryDirectory.appendingPathComponent("tl-\(UUID().uuidString).ndjson")
        defer { try? FileManager.default.removeItem(at: cache) }
        let url = try #require(URL(string: "https://example.invalid/log.ndjson"))

        StubProtocol.body = full
        let accepted = try await TransparencyLog.fetchAndCache(
            from: url, urlSession: Self.stubSession(), cacheFile: cache, defaults: defaults,
        )
        #expect(accepted.headSeq == lines.count)
        #expect(TransparencyLog.loadHead(defaults: defaults)?.seq == lines.count)
        #expect(TransparencyLog.loadCachedLog(cacheFile: cache, defaults: defaults) == accepted)

        StubProtocol.body = shorter
        await #expect(throws: TransparencyLog.FetchError.rollback) {
            _ = try await TransparencyLog.fetchAndCache(
                from: url, urlSession: Self.stubSession(), cacheFile: cache, defaults: defaults,
            )
        }
        // The refusal left the cache and the head alone.
        #expect(TransparencyLog.loadHead(defaults: defaults)?.seq == lines.count)
        #expect(TransparencyLog.loadCachedLog(cacheFile: cache, defaults: defaults) == accepted)

        // A cache that no longer extends the head is dropped, not trusted.
        try shorter.write(to: cache)
        #expect(TransparencyLog.loadCachedLog(cacheFile: cache, defaults: defaults) == nil)
        #expect(!FileManager.default.fileExists(atPath: cache.path))
    }

    @MainActor
    @Test("a body that is not a valid log is refused as a whole")
    func invalidBodyIsRefused() async throws {
        let defaults = try #require(UserDefaults(suiteName: "test-bad-\(UUID().uuidString)"))
        let cache = FileManager.default.temporaryDirectory.appendingPathComponent("tl-\(UUID().uuidString).ndjson")
        defer { try? FileManager.default.removeItem(at: cache) }
        StubProtocol.body = Data("{\"entry\":{\"binary_sha256\":\"x\",\"binary_size\":1e30}}\n".utf8)
        await #expect(throws: TransparencyLog.FetchError.empty) {
            _ = try await TransparencyLog.fetchAndCache(
                from: URL(string: "https://example.invalid/log.ndjson"), urlSession: Self.stubSession(),
                cacheFile: cache, defaults: defaults,
            )
        }
        #expect(!FileManager.default.fileExists(atPath: cache.path))
    }
}
