import Foundation
import PizziniCryptoCore
import Security
import Testing

/// `Keychain.lookup` keeps "the row is not there" apart from "the row cannot be read now". The status paths that need a locked
/// device cannot be produced on a simulator, so the system call is injected.
@Suite("Keychain lookup")
struct KeychainLookupTests {
    private struct Reply {
        let status: OSStatus
        let data: Data?
    }

    /// Replies with each entry in turn.
    private final class Script: @unchecked Sendable {
        private var replies: [Reply]
        init(_ replies: [Reply]) { self.replies = replies }
        func next(_ out: UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus {
            let reply = replies.removeFirst()
            if let data = reply.data { out?.pointee = data as CFData }
            return reply.status
        }
    }

    @Test func statusCodesMapToThreeValues() {
        let payload = Data([1, 2, 3])
        let script = Script([
            Reply(status: 0, data: payload),
            Reply(status: errSecItemNotFound, data: nil),
            Reply(status: -25308, data: nil),  // errSecInteractionNotAllowed
            Reply(status: -25291, data: nil),  // errSecNotAvailable
            Reply(status: -25293, data: nil),  // errSecAuthFailed
            Reply(status: -26275, data: nil),  // errSecDecode (Security.framework value)
            Reply(status: -34018, data: nil),  // errSecMissingEntitlement
            Reply(status: 0, data: nil),       // success without data
        ])
        func lookup() -> KeychainLookup {
            Keychain.lookup(account: "x", secItemCopy: { _, out in script.next(out) })
        }
        #expect(lookup() == .found(payload))
        #expect(lookup() == .notFound)
        #expect(lookup() == .unavailable(-25308))
        #expect(lookup() == .unavailable(-25291))
        #expect(lookup() == .unavailable(-25293))
        #expect(lookup() == .unavailable(-26275))
        #expect(lookup() == .unavailable(-34018))
        #expect(lookup() == .unavailable(errSecDecode), "a success that carries no data is unreadable, not absent")
    }

    @Test func dataAccessorOnlyYieldsFoundRows() {
        #expect(KeychainLookup.found(Data([7])).data == Data([7]))
        #expect(KeychainLookup.notFound.data == nil)
        #expect(KeychainLookup.unavailable(-25308).data == nil)
    }

    @Test func queryAsksForOneNonSynchronizableRow() {
        var seen: [String: Any] = [:]
        _ = Keychain.lookup(account: "acct", secItemCopy: { query, _ in
            seen = query as? [String: Any] ?? [:]
            return errSecItemNotFound
        })
        #expect(seen[kSecAttrAccount as String] as? String == "acct")
        #expect(seen[kSecAttrSynchronizable as String] as? Bool == false)
        #expect(seen[kSecReturnData as String] as? Bool == true)
    }
}
