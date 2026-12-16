import Foundation
import Testing
@testable import pizzini

/// A verified chain must not be installed once the state it belongs to is gone.
@MainActor
@Suite("Device chain install guard", .serialized)
struct HashChainTokenInstallGuardTests {
    @Test("a verified device chain arriving after the state was wiped installs nothing")
    func wipedStateDropsChain() async throws {
        SQLiteStorage._resetForTesting()
        let path = NSTemporaryDirectory() + "pizzini-chainguard-\(UUID()).sqlite"
        _ = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: Data(repeating: 0xC8, count: 32))
        let store = ChatStore()
        let seed = Data(repeating: 2, count: 32)
        let payload = Data(repeating: 1, count: 16) + seed + HashChainToken.applyHash(seed, times: 8)
            + Data([0, 0, 0, 8]) + Data([0, 0, 0, 1])
        store.installDeviceChain(payload: payload, peer: Data(repeating: 9, count: 32), device: 2)
        HashChainToken.chainVerifyQueue.sync {}
        await withCheckedContinuation { (done: CheckedContinuation<Void, Never>) in
            DispatchQueue.main.async { done.resume() }
        }
        #expect(store.devices.channels.isEmpty)
    }
}
