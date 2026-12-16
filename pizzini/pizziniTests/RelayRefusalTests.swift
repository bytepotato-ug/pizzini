import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// What the app tells the user when a relay remembers a different post-quantum identity for the account (docs/PROTOCOL.md 7.14.5a),
/// and how patiently it retries.
@MainActor
@Suite("Relay refusal: calm text and slow retries")
struct RelayRefusalTests {
    @Test("the explanation says what happened, when it resolves and that other relays may work, without dashes")
    func text() {
        for refusal in [PQRefusal(reason: 1, days: 7), PQRefusal(reason: 2, days: 3), PQRefusal(reason: 1, days: 0), PQRefusal(reason: 3, days: 0)] {
            let t = ChatStore.pqRefusalText(refusal)
            #expect(t.contains("other relays may still work"))
            #expect(t.contains("about once an hour"))
            #expect(!t.contains("\u{2014}") && !t.contains("\u{2013}"), "no dash used as punctuation")
            #expect(!t.contains("%"), "no unfilled placeholder")
        }
        #expect(ChatStore.pqRefusalText(PQRefusal(reason: 1, days: 7)).contains("7"))
        #expect(ChatStore.pqRefusalText(PQRefusal(reason: 1, days: 7)).contains("different post-quantum identity"))
        #expect(ChatStore.pqRefusalText(PQRefusal(reason: 3, days: 0)).contains("right now"))
    }

    @Test("reason 4 gets its own text, not the text about a different remembered identity")
    func reasonFour() {
        let t = ChatStore.pqRefusalText(PQRefusal(reason: 4, days: 0))
        #expect(t.contains("needs this account's post-quantum identity"))
        #expect(t.contains("This device does not have it yet"))
        #expect(!t.contains("different post-quantum identity"))
        #expect(!t.contains("\u{2014}") && !t.contains("\u{2013}"))
        // A days value must not pull reason 4 into the days wording.
        #expect(ChatStore.pqRefusalText(PQRefusal(reason: 4, days: 5)) == t)
    }

    @Test("the client state text depends on the refusal reason")
    func stateTextByReason() {
        let four = RelayClient.refusedStateText(reason: 4)
        #expect(four.contains("needs this account's post-quantum identity"))
        for r: UInt8 in [1, 2, 3] {
            #expect(RelayClient.refusedStateText(reason: r) == "This relay remembers a different post-quantum identity for this account.")
        }
        #expect(four != RelayClient.refusedStateText(reason: 1))
    }

    @Test("a refused relay is retried once an hour, far above the ordinary backoff ceiling")
    func retryDelay() {
        #expect(ChatStore.pqRefusalRetryDelay == 3600)
        #expect(ChatStore.pqRefusalRetryDelay > ChatStore.perRelayBackoffCeiling * 10)
    }
}
