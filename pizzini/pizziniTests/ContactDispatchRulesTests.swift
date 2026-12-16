import Foundation
import Testing
import PizziniCryptoCore
@testable import pizzini

/// Which handler a contact's inner envelope reaches by sender device, as the Rust core decides it.
@Suite("Contact dispatch by sender device")
struct ContactDispatchRulesTests {
    @Test("the chain seed of device 1 replaces the primary chain, the seed of devices 2 to 5 only their own")
    func seed() {
        #expect(ContactDispatchRules.route(kind: .chainSeedDelivery, senderDevice: 1) == .primaryChain)
        for d in UInt8(2)...5 { #expect(ContactDispatchRules.route(kind: .chainSeedDelivery, senderDevice: d) == .deviceChain) }
    }

    @Test("a session refresh counts from device 1 only")
    func refresh() {
        #expect(ContactDispatchRules.route(kind: .sessionRefresh, senderDevice: 1) == .sessionRefresh)
        for d in UInt8(2)...5 { #expect(ContactDispatchRules.route(kind: .sessionRefresh, senderDevice: d) == .ignore) }
    }

    @Test("a chain refresh request serves the chain from device 1 and resets the channel of any other device")
    func request() {
        #expect(ContactDispatchRules.route(kind: .chainRefreshRequest, senderDevice: 1) == .serveChain)
        for d in UInt8(2)...5 { #expect(ContactDispatchRules.route(kind: .chainRefreshRequest, senderDevice: d) == .resetChannel) }
    }

    @Test("other kinds do not depend on the device")
    func others() {
        #expect(ContactDispatchRules.route(kind: .chat, senderDevice: 2) == nil)
    }

    @Test("the store dispatch asks the rules for the three device dependent kinds and passes the device on")
    func wiring() throws {
        let src = try String(contentsOfFile: URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("pizzini/ChatStore.swift").path, encoding: .utf8)
        #expect(src.contains("handleChainSeedDelivery(payload: Data(payload), contactIdx: idx, device: received.device)"))
        #expect(src.contains("ContactDispatchRules.route(kind: kind, senderDevice: received.device) == .sessionRefresh"))
        #expect(src.contains("ContactDispatchRules.route(kind: kind, senderDevice: received.device) == .serveChain"))
        #expect(src.contains("resetDeviceChannel(identity: received.peer, device: received.device)"))
    }
}
