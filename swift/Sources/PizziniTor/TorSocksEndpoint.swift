// Where the app dials to reach the SOCKS5 proxy in front of Tor.
//
// With the embedded Arti client the proxy is a Unix domain socket inside
// the app container (no listening TCP port exists anywhere). The C tor
// fallback (Swift condition `PIZZINI_C_TOR`) still exposes a loopback TCP
// port. `TorController.bootstrap()` returns one of these and
// `RelayClient` turns it into an `NWEndpoint`.

import CryptoKit
import Foundation
import Network

public enum TorSocksEndpoint: Sendable, Equatable, CustomStringConvertible {
    /// Loopback TCP port (C tor only).
    case tcp(UInt16)
    /// Unix domain socket path (Arti). Must fit `sockaddr_un.sun_path`
    /// (103 bytes plus NUL on Darwin).
    case unix(path: String)

    /// The Network.framework endpoint to hand to `NWConnection`, or nil
    /// when the value cannot form one (port 0).
    public var nwEndpoint: NWEndpoint? {
        switch self {
        case .tcp(let port):
            guard let nwPort = NWEndpoint.Port(rawValue: port), port != 0 else { return nil }
            return .hostPort(host: .ipv4(.loopback), port: nwPort)
        case .unix(let path):
            guard !path.isEmpty else { return nil }
            return .unix(path: path)
        }
    }

    /// Parameters for `NWConnection(to:using:)`. `.tcp` for both cases:
    /// measured on macOS and the iOS Simulator, an `NWConnection` to a
    /// Unix endpoint with empty `NWParameters()` waits forever with
    /// "Network is down" (ENETDOWN), while `.tcp` connects and carries
    /// stream data normally.
    public var nwParameters: NWParameters { .tcp }

    public var description: String {
        switch self {
        case .tcp(let port): return "127.0.0.1:\(port)"
        case .unix(let path): return "unix:\((path as NSString).lastPathComponent)"
        }
    }
}

/// Picks the path of the Arti SOCKS socket. Pure and tested.
///
/// `sockaddr_un.sun_path` holds only 104 bytes on Darwin, and an app
/// container path on a device is already about 85 bytes (the Application
/// Support directory exceeds the limit on its own), so the socket lives in
/// the container's temporary directory, in a private `pzt` subdirectory
/// that Arti creates with mode 0700. In the iOS Simulator the container
/// path is far longer; there (and only if the first choice does not fit)
/// the socket goes to a short, per-container directory under `/tmp`,
/// which the Simulator's host-side processes can write to.
public enum ArtiSocketPath {
    public static let maxBytes = 103

    public static func choose(temporaryDirectory: String, fallbackRoot: String = "/tmp") -> String? {
        let base = temporaryDirectory.hasSuffix("/") ? String(temporaryDirectory.dropLast()) : temporaryDirectory
        let primary = base + "/pzt/s"
        if primary.utf8.count <= maxBytes { return primary }
        // Short stable per-container name so two installs (or two
        // simulators) never share a socket.
        let digest = SHA256.hash(data: Data(base.utf8))
        let tag = digest.prefix(6).map { String(format: "%02x", $0) }.joined()
        let fallback = "\(fallbackRoot)/pzt-\(tag)/s"
        return fallback.utf8.count <= maxBytes ? fallback : nil
    }
}
