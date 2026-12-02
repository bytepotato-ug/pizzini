import Foundation
import Network
import Testing
import PizziniTor
@testable import PizziniCryptoCore

/// The transport the app uses to reach Tor's SOCKS proxy: endpoint
/// selection, the Unix socket path rule, and the SOCKS5 framing that
/// `RelayClient` speaks, exercised over a real Unix domain socket with
/// `NWConnection` (the same connection type `RelayClient` uses).
@Suite("TorSocksEndpoint and SOCKS5 over a Unix socket")
struct TorSocksEndpointTests {
    // ─── Endpoint selection ────────────────────────────────────────────

    @Test("tcp endpoint is loopback IPv4 with the given port")
    func tcpEndpoint() {
        let ep = TorSocksEndpoint.tcp(39_150)
        guard case .hostPort(let host, let port) = ep.nwEndpoint else {
            Issue.record("expected hostPort")
            return
        }
        #expect(host == .ipv4(.loopback))
        #expect(port.rawValue == 39_150)
        #expect(ep.description == "127.0.0.1:39150")
    }

    @Test("tcp port 0 and an empty unix path make no endpoint")
    func invalidEndpoints() {
        #expect(TorSocksEndpoint.tcp(0).nwEndpoint == nil)
        #expect(TorSocksEndpoint.unix(path: "").nwEndpoint == nil)
    }

    @Test("unix endpoint carries the path and logs only its last component")
    func unixEndpoint() {
        let ep = TorSocksEndpoint.unix(path: "/var/mobile/Containers/Data/Application/X/tmp/pzt/s")
        #expect(ep.nwEndpoint == .unix(path: "/var/mobile/Containers/Data/Application/X/tmp/pzt/s"))
        #expect(ep.description == "unix:s")
    }

    // ─── Socket path rule ──────────────────────────────────────────────

    @Test("a device-sized temporary directory keeps the socket inside the container")
    func deviceSizedPath() throws {
        let tmp = "/private/var/mobile/Containers/Data/Application/0A1B2C3D-0000-4000-8000-ABCDEF012345/tmp/"
        let path = try #require(ArtiSocketPath.choose(temporaryDirectory: tmp))
        #expect(path == tmp + "pzt/s")
        #expect(path.utf8.count <= ArtiSocketPath.maxBytes)
    }

    @Test("a simulator-sized temporary directory falls back to a short per-container path")
    func simulatorSizedPath() throws {
        let tmp = "/Users/someone/Library/Developer/CoreSimulator/Devices/33735D65-BC01-4316-B01E-F245A6AA7F7A/data/Containers/Data/Application/0A1B2C3D-0000-4000-8000-ABCDEF012345/tmp/"
        let path = try #require(ArtiSocketPath.choose(temporaryDirectory: tmp))
        #expect(path.hasPrefix("/tmp/pzt-"))
        #expect(path.hasSuffix("/s"))
        #expect(path.utf8.count <= ArtiSocketPath.maxBytes)
        // Stable per container, different between containers.
        #expect(path == ArtiSocketPath.choose(temporaryDirectory: tmp))
        #expect(path != ArtiSocketPath.choose(temporaryDirectory: tmp + "other/"))
    }

    @Test("no path at all when even the fallback cannot fit")
    func impossiblePath() {
        let tmp = String(repeating: "x", count: 200) + "/"
        #expect(ArtiSocketPath.choose(temporaryDirectory: tmp, fallbackRoot: "/" + String(repeating: "y", count: 120)) == nil)
    }

    // ─── SOCKS5 framing over a real Unix socket ────────────────────────

    /// Minimal SOCKS5 server on a Unix socket: accepts one client,
    /// answers the greeting, records the CONNECT target, replies success
    /// and then echoes what it receives upside down (uppercased).
    final class StubSocksServer: @unchecked Sendable {
        let path: String
        private var listenFD: Int32 = -1
        private let lock = NSLock()
        private var _target: (host: String, port: UInt16)?
        var target: (host: String, port: UInt16)? { lock.withLock { _target } }

        init() throws {
            let dir = ArtiSocketPath.choose(temporaryDirectory: NSTemporaryDirectory())!
            path = (dir as NSString).deletingLastPathComponent + "/stub-\(UInt32.random(in: 0...UInt32.max))"
            try FileManager.default.createDirectory(
                atPath: (path as NSString).deletingLastPathComponent,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
            listenFD = socket(AF_UNIX, SOCK_STREAM, 0)
            guard listenFD >= 0 else { throw POSIXError(.EIO) }
            var addr = sockaddr_un()
            addr.sun_family = sa_family_t(AF_UNIX)
            let bytes = Array(path.utf8)
            guard bytes.count < MemoryLayout.size(ofValue: addr.sun_path) else { throw POSIXError(.ENAMETOOLONG) }
            withUnsafeMutableBytes(of: &addr.sun_path) { buf in
                buf.copyBytes(from: bytes)
                buf[bytes.count] = 0
            }
            let rc = withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    bind(listenFD, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
                }
            }
            guard rc == 0, listen(listenFD, 4) == 0 else { throw POSIXError(.EADDRINUSE) }
            let fd = listenFD
            Thread.detachNewThread { [self] in serve(listenFD: fd) }
        }

        deinit { close(listenFD); unlink(path) }

        private func readExactly(_ fd: Int32, _ n: Int) -> [UInt8]? {
            var out = [UInt8](repeating: 0, count: n)
            var got = 0
            while got < n {
                let r = out.withUnsafeMutableBytes { read(fd, $0.baseAddress! + got, n - got) }
                if r <= 0 { return nil }
                got += r
            }
            return out
        }

        private func serve(listenFD: Int32) {
            let fd = accept(listenFD, nil, nil)
            guard fd >= 0 else { return }
            defer { close(fd) }
            guard let greet = readExactly(fd, 3), greet == [5, 1, 0] else { return }
            _ = write(fd, [5, 0], 2)
            guard let head = readExactly(fd, 5), head[0] == 5, head[1] == 1, head[3] == 3,
                  let rest = readExactly(fd, Int(head[4]) + 2) else { return }
            let host = String(decoding: rest.prefix(Int(head[4])), as: UTF8.self)
            let port = UInt16(rest[Int(head[4])]) << 8 | UInt16(rest[Int(head[4]) + 1])
            lock.withLock { _target = (host, port) }
            let ok: [UInt8] = [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]
            _ = write(fd, ok, ok.count)
            while let b = readExactly(fd, 1) {
                let up = [UInt8(String(decoding: b, as: UTF8.self).uppercased().utf8.first ?? b[0])]
                _ = write(fd, up, 1)
            }
        }
    }

    private func receive(_ conn: NWConnection, min: Int, max: Int) async throws -> Data {
        try await withCheckedThrowingContinuation { cont in
            conn.receive(minimumIncompleteLength: min, maximumLength: max) { data, _, _, error in
                if let error { cont.resume(throwing: error) } else { cont.resume(returning: data ?? Data()) }
            }
        }
    }

    private func send(_ conn: NWConnection, _ data: Data) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            conn.send(content: data, completion: .contentProcessed { error in
                if let error { cont.resume(throwing: error) } else { cont.resume() }
            })
        }
    }

    @Test("NWConnection reaches a Unix socket proxy and RelayClient's SOCKS5 framing round-trips")
    func socks5OverUnixSocket() async throws {
        let server = try StubSocksServer()
        let ep = TorSocksEndpoint.unix(path: server.path)
        let conn = NWConnection(to: try #require(ep.nwEndpoint), using: ep.nwParameters)

        // Wait for .ready (or fail the test with the reason).
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            let once = TorController.SingleFire()
            conn.stateUpdateHandler = { state in
                switch state {
                case .ready: if once.claim() { cont.resume() }
                case .failed(let e): if once.claim() { cont.resume(throwing: e) }
                case .waiting(let e): if once.claim() { cont.resume(throwing: e) }
                default: break
                }
            }
            conn.start(queue: .global())
        }
        defer { conn.cancel() }

        try await send(conn, Socks5.clientGreeting)
        let greetReply = try await receive(conn, min: 2, max: 2)
        _ = try Socks5.parseGreetingReply(greetReply)

        let host = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion"
        try await send(conn, try Socks5.connectRequest(host: host, port: 80))
        let reply = try await receive(conn, min: 1, max: 262)
        guard case .complete(let consumed) = try Socks5.tryParseConnectReply(reply) else {
            Issue.record("incomplete CONNECT reply")
            return
        }
        #expect(consumed == reply.count)
        #expect(server.target?.host == host)
        #expect(server.target?.port == 80)

        // The stream behind the reply is the relay stream.
        try await send(conn, Data("relay".utf8))
        let echoed = try await receive(conn, min: 5, max: 5)
        #expect(String(decoding: echoed, as: UTF8.self) == "RELAY")
    }
}
