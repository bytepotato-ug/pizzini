import Foundation
import Network

/// The label of the peer a connection comes from, used to count failed
/// handshakes per source on the new phone.
///
/// One address of a local network must not be able to use up the whole budget
/// of failed handshakes, so the new phone counts per source. A source is an
/// IPv4 address, or the first 64 bits of an IPv6 address (a device owns a whole
/// /64 and can pick any address in it, so the full address would be no limit at
/// all). The spelling is the same as in client-core (`source_label`).
nonisolated enum TransferSource {
    /// The counting key for an address as text (no port). Brackets and an
    /// interface suffix (`fe80::1%en0`) are ignored, an IPv4 address inside an
    /// IPv6 one (`::ffff:10.0.0.7`) counts as the IPv4 address. Nil when the text
    /// is not an IP address.
    static func label(raw: String) -> String? {
        var text = raw.trimmingCharacters(in: .whitespaces)
        if text.hasPrefix("[") { text.removeFirst() }
        if text.hasSuffix("]") { text.removeLast() }
        if let zone = text.firstIndex(of: "%") { text = String(text[..<zone]) }
        var v4 = in_addr()
        if inet_pton(AF_INET, text, &v4) == 1 {
            return label(bytes: withUnsafeBytes(of: &v4) { Array($0) })
        }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, text, &v6) == 1 {
            return label(bytes: withUnsafeBytes(of: &v6) { Array($0) })
        }
        return nil
    }

    /// The label for the address bytes of an IPv4 (4) or IPv6 (16) address.
    static func label(bytes b: [UInt8]) -> String? {
        switch b.count {
        case 4:
            return b.map(String.init).joined(separator: ".")
        case 16:
            if b[0..<10].allSatisfy({ $0 == 0 }), b[10] == 0xFF, b[11] == 0xFF {
                return b[12...].map(String.init).joined(separator: ".")
            }
            let groups = (0..<4).map { UInt16(b[2 * $0]) << 8 | UInt16(b[2 * $0 + 1]) }
            return groups.map { String($0, radix: 16) }.joined(separator: ":")
        default:
            return nil
        }
    }

    /// The label of a resolved peer endpoint; nil for a service or host name, so
    /// that such a connection only counts toward the total.
    static func label(endpoint: NWEndpoint?) -> String? {
        guard case .hostPort(let host, _)? = endpoint else { return nil }
        switch host {
        case .ipv4(let a): return label(bytes: Array(a.rawValue))
        case .ipv6(let a): return label(bytes: Array(a.rawValue))
        case .name: return nil
        @unknown default: return nil
        }
    }
}
