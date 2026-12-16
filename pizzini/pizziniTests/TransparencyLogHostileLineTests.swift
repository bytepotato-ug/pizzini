import Foundation
import Testing
@testable import pizzini

/// Unsigned, hostile lines in the fetched log. The log is read before any
/// signature is checked, so no value in it may crash the app, and the
/// download itself has a size limit.
@Suite("TransparencyLog hostile lines", .serialized)
struct TransparencyLogHostileLineTests {
    private static let repoRoot = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()

    private static func realLog() throws -> String {
        try String(contentsOf: repoRoot.appendingPathComponent("transparency-log.ndjson"), encoding: .utf8)
    }

    private static func hostileLine(_ value: String) -> String {
        #"{"entry":{"binary_sha256":"00","binary_size":\#(value),"git_sha":"00"},"signed_at":"2026-12-15T00:00:00Z"}"#
    }

    private static let values = ["1e30", "1e400", "99999999999999999999", "-1", "3.5", "true"]

    @Test("a hostile line alone is a shape error on line 1", arguments: values)
    func aloneIsShapeError(_ value: String) throws {
        let keys = try #require(TransparencyLogConfig.logKeys)
        let result = TransparencyLog.evaluate(Data((Self.hostileLine(value) + "\n").utf8), keys: keys)
        #expect(result == .failure(TransparencyLog.LogError(code: .badShape, line: 1)))
    }

    @Test("a hostile line appended after the real log is a shape error on its line", arguments: values)
    func appendedIsShapeError(_ value: String) throws {
        let keys = try #require(TransparencyLogConfig.logKeys)
        let real = try Self.realLog()
        let count = real.split(separator: "\n", omittingEmptySubsequences: true).count
        let result = TransparencyLog.evaluate(Data((real + Self.hostileLine(value) + "\n").utf8), keys: keys)
        #expect(result == .failure(TransparencyLog.LogError(code: .badShape, line: count + 1)))
    }

    // MARK: download limit

    private final class StubProtocol: URLProtocol {
        nonisolated(unsafe) static var body = Data()
        nonisolated(unsafe) static var declaredLength: Int?
        override class func canInit(with request: URLRequest) -> Bool { true }
        override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
        override func startLoading() {
            var headers: [String: String] = [:]
            if let declared = Self.declaredLength { headers["Content-Length"] = String(declared) }
            let response = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: headers)!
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
    @Test("a hostile body is refused as a whole and leaves no cache", arguments: values)
    func hostileBodyIsRefused(_ value: String) async throws {
        let defaults = try #require(UserDefaults(suiteName: "test-hostile-\(UUID().uuidString)"))
        let cache = FileManager.default.temporaryDirectory.appendingPathComponent("tl-\(UUID().uuidString).ndjson")
        defer { try? FileManager.default.removeItem(at: cache) }
        StubProtocol.declaredLength = nil
        StubProtocol.body = Data((Self.hostileLine(value) + "\n").utf8)
        await #expect(throws: TransparencyLog.FetchError.empty) {
            _ = try await TransparencyLog.fetchAndCache(
                from: URL(string: "https://example.invalid/log.ndjson"), urlSession: Self.stubSession(),
                cacheFile: cache, defaults: defaults,
            )
        }
        #expect(!FileManager.default.fileExists(atPath: cache.path))
    }

    @MainActor
    @Test("a body over the size limit is cut off during the download")
    func oversizedBodyIsRefused() async throws {
        let defaults = try #require(UserDefaults(suiteName: "test-big-\(UUID().uuidString)"))
        let cache = FileManager.default.temporaryDirectory.appendingPathComponent("tl-\(UUID().uuidString).ndjson")
        defer { try? FileManager.default.removeItem(at: cache) }
        StubProtocol.declaredLength = nil
        StubProtocol.body = Data(repeating: 0x41, count: TransparencyLog.Limits.maxLogBytes + 1)
        await #expect(throws: TransparencyLog.FetchError.http("response too large")) {
            _ = try await TransparencyLog.fetchAndCache(
                from: URL(string: "https://example.invalid/log.ndjson"), urlSession: Self.stubSession(),
                cacheFile: cache, defaults: defaults,
            )
        }
        #expect(!FileManager.default.fileExists(atPath: cache.path))
    }

    @MainActor
    @Test("a declared length over the limit is refused before reading the body")
    func declaredLengthIsRefused() async throws {
        let defaults = try #require(UserDefaults(suiteName: "test-declared-\(UUID().uuidString)"))
        let cache = FileManager.default.temporaryDirectory.appendingPathComponent("tl-\(UUID().uuidString).ndjson")
        defer { try? FileManager.default.removeItem(at: cache) }
        StubProtocol.declaredLength = TransparencyLog.Limits.maxLogBytes + 1
        StubProtocol.body = Data("x".utf8)
        await #expect(throws: TransparencyLog.FetchError.http("response too large")) {
            _ = try await TransparencyLog.fetchAndCache(
                from: URL(string: "https://example.invalid/log.ndjson"), urlSession: Self.stubSession(),
                cacheFile: cache, defaults: defaults,
            )
        }
    }
}
