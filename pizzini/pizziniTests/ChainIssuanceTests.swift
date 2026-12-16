import Foundation
import PizziniCryptoCore
import PizziniDB
import Testing
@testable import pizzini

/// Issuing a chain to a contact device: the order of the frames, what the register holds afterwards, a failed
/// delivery, the cap on superseded chains, and how a relay's notice about a chain is answered.
@MainActor
@Suite("Chain issuance", .serialized)
struct ChainIssuanceTests {
    private let alice = Data(repeating: 0xA1, count: 33)
    private let bob = Data(repeating: 0xB2, count: 33)

    private func makeStorage() throws -> SQLiteStorage {
        SQLiteStorage._resetForTesting()
        let path = FileManager.default.temporaryDirectory.appendingPathComponent("pz-issuance-\(UUID().uuidString).sqlite").path
        return try SQLiteStorage._bootstrapForTesting(path: path, rawKey: Data(repeating: 0x45, count: 32))
    }

    /// A relay stand-in that writes every frame the flow sends into one list, in order.
    private final class Wire {
        var frames: [String] = []
        func relays() -> ChainIssuanceRelays {
            ChainIssuanceRelays(
                register: { [self] c in frames.append("register v\(c.version) \(c.chainID.first!)") },
                deregister: { [self] id, mode in frames.append("deregister \(mode == .remove ? "remove" : "retire") \(id.first!)") },
            )
        }
    }

    private func chain(_ n: UInt8) -> HashChainToken.Chain {
        let m = HashChainToken.mintChain()
        return HashChainToken.Chain(
            chainID: Data(repeating: n, count: 16), seed: m.seed, length: m.length, root: m.root, nextIndex: 1, version: m.version,
        )
    }

    private func states(_ s: SQLiteStorage, owner: Data, device: UInt8 = 1) throws -> [UInt8: IssuedChainState] {
        Dictionary(uniqueKeysWithValues: try s.issuedChains(owner: owner, device: device).map { ($0.baseChainID[0], $0.state) })
    }

    @Test("register first, then the seed, then the previous chain is retired; the register keeps one active row")
    func order() throws {
        defer { SQLiteStorage._resetForTesting() }
        let s = try makeStorage()
        let wire = Wire()
        var rowAtSeed: [UInt8: IssuedChainState] = [:]
        let first = ChainIssuance.issue(chain: chain(1), owner: alice, device: 1, storage: s, relays: wire.relays()) {
            wire.frames.append("seed 1"); return true
        }
        #expect(first)
        #expect(wire.frames == ["register v1 1", "seed 1"])
        let second = ChainIssuance.issue(chain: chain(2), owner: alice, device: 1, storage: s, relays: wire.relays()) {
            // The row exists before the network is used and the old chain is still active while the seed goes out.
            rowAtSeed = (try? states(s, owner: alice)) ?? [:]
            wire.frames.append("seed 2"); return true
        }
        #expect(second)
        #expect(rowAtSeed == [1: .active, 2: .active])
        #expect(wire.frames == ["register v1 1", "seed 1", "register v1 2", "seed 2", "deregister retire 1"])
        #expect(try states(s, owner: alice) == [1: .superseded, 2: .active])
    }

    @Test("the row is written before any frame is sent")
    func rowBeforeNetwork() throws {
        defer { SQLiteStorage._resetForTesting() }
        let s = try makeStorage()
        var rows = -1
        let relays = ChainIssuanceRelays(
            register: { _ in rows = (try? s.loadIssuedChains().count) ?? -2 },
            deregister: { _, _ in },
        )
        ChainIssuance.issue(chain: chain(1), owner: alice, device: 1, storage: s, relays: relays) { true }
        #expect(rows == 1)
    }

    @Test("a seed that could not be sent removes the new row and the registration, the previous chain stays active")
    func failedDelivery() throws {
        defer { SQLiteStorage._resetForTesting() }
        let s = try makeStorage()
        let wire = Wire()
        ChainIssuance.issue(chain: chain(1), owner: alice, device: 1, storage: s, relays: wire.relays()) { true }
        wire.frames.removeAll()
        let ok = ChainIssuance.issue(chain: chain(2), owner: alice, device: 1, storage: s, relays: wire.relays()) {
            wire.frames.append("seed 2"); return false
        }
        #expect(!ok)
        #expect(wire.frames == ["register v1 2", "seed 2", "deregister remove 2"])
        #expect(try states(s, owner: alice) == [1: .active])
    }

    @Test("at most three superseded chains per contact device: the fourth supersession withdraws the oldest at once")
    func cap() throws {
        defer { SQLiteStorage._resetForTesting() }
        let s = try makeStorage()
        let wire = Wire()
        for n in 1...5 {
            ChainIssuance.issue(
                chain: chain(UInt8(n)), owner: alice, device: 1, storage: s, relays: wire.relays(),
                now: Date(timeIntervalSince1970: 1_700_000_000 + Double(n) * 60),
            ) { true }
        }
        #expect(try states(s, owner: alice) == [1: .revoked, 2: .superseded, 3: .superseded, 4: .superseded, 5: .active])
        #expect(wire.frames.suffix(2) == ["deregister retire 4", "deregister remove 1"])
    }

    @Test("two devices of one contact, and two contacts, are counted apart")
    func separateCounts() throws {
        defer { SQLiteStorage._resetForTesting() }
        let s = try makeStorage()
        let wire = Wire()
        ChainIssuance.issue(chain: chain(1), owner: alice, device: 1, storage: s, relays: wire.relays()) { true }
        ChainIssuance.issue(chain: chain(2), owner: alice, device: 2, storage: s, relays: wire.relays()) { true }
        ChainIssuance.issue(chain: chain(3), owner: bob, device: 1, storage: s, relays: wire.relays()) { true }
        #expect(!wire.frames.contains { $0.hasPrefix("deregister") })
        ChainIssuance.issue(chain: chain(4), owner: alice, device: 1, storage: s, relays: wire.relays()) { true }
        #expect(wire.frames.filter { $0.hasPrefix("deregister") } == ["deregister retire 1"])
        #expect(try states(s, owner: alice, device: 2) == [2: .active])
        #expect(try states(s, owner: bob) == [3: .active])
    }

    @Test("without a database the frame order is kept and nothing is recorded")
    func withoutStorage() {
        let wire = Wire()
        let ok = ChainIssuance.issue(chain: chain(1), owner: alice, device: 1, storage: nil, relays: wire.relays()) {
            wire.frames.append("seed 1"); return true
        }
        #expect(ok)
        #expect(wire.frames == ["register v1 1", "seed 1"])
    }

    @Test("both issuing paths of the app go through the issuance flow")
    func wiring() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("pizzini")
        let store = try String(contentsOf: root.appendingPathComponent("ChatStore.swift"), encoding: .utf8)
        let devices = try String(contentsOf: root.appendingPathComponent("Devices/ChatStore+Devices.swift"), encoding: .utf8)
        func body(_ src: String, from marker: String, length: Int) -> String {
            guard let r = src.range(of: marker) else { return "" }
            return String(src[r.lowerBound...].prefix(length))
        }
        let seed = body(store, from: "private func sendChainSeedDelivery", length: 700)
        let dev = body(devices, from: "func serveDeviceChain", length: 700)
        #expect(seed.contains("ChainIssuance.issue("))
        #expect(dev.contains("ChainIssuance.issue("))
        #expect(!seed.contains("sendRegisterChain") && !dev.contains("sendRegisterChain"))
    }

    // MARK: - Notices

    private let namespace = Data(repeating: 0x7A, count: 32)

    private func scoped(_ c: HashChainToken.Chain, _ ns: Data? = nil) -> Data {
        HashChainToken.relayScopedChainID(baseChainID: c.chainID, relayNamespace: ns ?? namespace)
    }

    private func noticeStore() throws -> (ChatStore, HashChainToken.Chain) {
        SQLiteStorage._resetForTesting()
        let path = NSTemporaryDirectory() + "pizzini-notice-\(UUID()).sqlite"
        _ = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: Data(repeating: 0xC6, count: 32))
        let store = ChatStore()
        var contact = Contact(identityPub: alice, displayName: "A", sessionEstablished: true, addedAt: Date())
        let c = chain(9)
        contact.outboundTokenChain = c
        store.state.contacts.append(contact)
        return (store, c)
    }

    @Test("unknown chain for the chain in use asks once per hour; the chain stays stored")
    func noticeCurrentChain() throws {
        defer { SQLiteStorage._resetForTesting() }
        let (store, c) = try noticeStore()
        var asked: [Data] = []
        let first = store.handleChainNotice(reason: 1, scopedChainID: scoped(c), namespace: namespace) { id, d in
            #expect(d == 1); asked.append(id)
        }
        let second = store.handleChainNotice(reason: 3, scopedChainID: scoped(c), namespace: namespace) { id, _ in asked.append(id) }
        #expect(first && !second)
        #expect(asked == [alice])
        #expect(store.state.contacts[0].outboundTokenChain == c)
    }

    @Test("a notice for a replaced chain, for another relay's id, or with reason 2, 4 or 17 starts nothing")
    func noticeIgnored() throws {
        defer { SQLiteStorage._resetForTesting() }
        let (store, c) = try noticeStore()
        var asked = 0
        let old = chain(3)
        func notice(_ reason: UInt8, _ id: Data) -> Bool {
            store.handleChainNotice(reason: reason, scopedChainID: id, namespace: namespace) { _, _ in asked += 1 }
        }
        #expect(!notice(1, scoped(old)))
        #expect(!notice(1, scoped(c, Data(repeating: 0x11, count: 32))))
        for reason: UInt8 in [2, 4, 16, 17, 18, 19] { #expect(!notice(reason, scoped(c))) }
        #expect(asked == 0)
        // The first real notice still goes through: nothing above used up the hour.
        #expect(notice(1, scoped(c)))
        #expect(asked == 1)
    }

    @Test("a chain of a contact device other than 1 is recovered through that device, once per hour")
    func noticeDevice() throws {
        defer { SQLiteStorage._resetForTesting() }
        let (store, _) = try noticeStore()
        let dc = chain(7)
        store.devices.channels[DeviceDirectory.Key(identity: alice, device: 2)] = .init(sessionEstablished: true, outboundChain: dc)
        var asked: [UInt8] = []
        let t0 = Date()
        #expect(store.handleChainNotice(reason: 1, scopedChainID: scoped(dc), namespace: namespace, now: t0) { _, d in asked.append(d) })
        #expect(!store.handleChainNotice(reason: 1, scopedChainID: scoped(dc), namespace: namespace, now: t0.addingTimeInterval(3000)) { _, d in asked.append(d) })
        #expect(store.handleChainNotice(reason: 1, scopedChainID: scoped(dc), namespace: namespace, now: t0.addingTimeInterval(3700)) { _, d in asked.append(d) })
        #expect(asked == [2, 2])
    }
}
