import Foundation
import PizziniCryptoCore
import PizziniDB
import Testing
@testable import pizzini

/// Blocking or removing a contact withdraws the chains issued to it at the relays and in the register; unblocking
/// changes nothing, and the emergency wipe sends no chain frames.
@MainActor
@Suite("Chain revocation", .serialized)
struct ChainRevocationTests {
    private let alice = Data(repeating: 0xA1, count: 33)
    private let bob = Data(repeating: 0xB2, count: 33)

    private func makeStorage() throws -> SQLiteStorage {
        SQLiteStorage._resetForTesting()
        let path = FileManager.default.temporaryDirectory.appendingPathComponent("pz-revoke-\(UUID().uuidString).sqlite").path
        return try SQLiteStorage._bootstrapForTesting(path: path, rawKey: Data(repeating: 0x46, count: 32))
    }

    private final class Wire {
        var frames: [String] = []
        func relays() -> ChainIssuanceRelays {
            ChainIssuanceRelays(
                register: { [self] c in frames.append("register \(c.chainID.first!)") },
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

    private func states(_ s: SQLiteStorage) throws -> [UInt8: IssuedChainState] {
        Dictionary(uniqueKeysWithValues: try s.loadIssuedChains().map { ($0.baseChainID[0], $0.state) })
    }

    /// alice device 1: chains 1 (superseded) and 2 (active); alice device 2: chain 3; bob device 1: chain 4.
    private func seeded(_ s: SQLiteStorage) {
        let wire = Wire()
        ChainIssuance.issue(chain: chain(1), owner: alice, device: 1, storage: s, relays: wire.relays()) { true }
        ChainIssuance.issue(chain: chain(2), owner: alice, device: 1, storage: s, relays: wire.relays()) { true }
        ChainIssuance.issue(chain: chain(3), owner: alice, device: 2, storage: s, relays: wire.relays()) { true }
        ChainIssuance.issue(chain: chain(4), owner: bob, device: 1, storage: s, relays: wire.relays()) { true }
    }

    @Test("every chain of the contact, on every device and in every state, is revoked and withdrawn; others stay")
    func revokeAll() throws {
        defer { SQLiteStorage._resetForTesting() }
        let s = try makeStorage()
        seeded(s)
        let wire = Wire()
        let changed = ChainRevocation.revoke(owner: alice, storage: s, relays: wire.relays())
        #expect(changed.count == 3)
        #expect(wire.frames == ["deregister remove 1", "deregister remove 2", "deregister remove 3"])
        #expect(try states(s) == [1: .revoked, 2: .revoked, 3: .revoked, 4: .active])
    }

    @Test("a second revocation sends nothing and keeps the time of the first, so the 90 days do not restart")
    func revokeTwice() throws {
        defer { SQLiteStorage._resetForTesting() }
        let s = try makeStorage()
        seeded(s)
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)
        ChainRevocation.revoke(owner: alice, storage: s, relays: Wire().relays(), now: t0)
        let wire = Wire()
        ChainRevocation.revoke(owner: alice, storage: s, relays: wire.relays(), now: t0.addingTimeInterval(86_400))
        #expect(wire.frames.isEmpty)
        let times = try s.loadIssuedChains().filter { $0.ownerIdentity == alice }.map(\.changedAt)
        #expect(Set(times) == [IssuedChainRules.milliseconds(t0)])
    }

    @Test("one device only: its chains go, the contact's other devices keep theirs")
    func revokeOneDevice() throws {
        defer { SQLiteStorage._resetForTesting() }
        let s = try makeStorage()
        seeded(s)
        let wire = Wire()
        ChainRevocation.revoke(owner: alice, device: 2, storage: s, relays: wire.relays())
        #expect(wire.frames == ["deregister remove 3"])
        #expect(try states(s) == [1: .superseded, 2: .active, 3: .revoked, 4: .active])
    }

    @Test("the revoked rows are replayed to a relay that connects later")
    func replayedOnConnect() throws {
        defer { SQLiteStorage._resetForTesting() }
        let s = try makeStorage()
        seeded(s)
        ChainRevocation.revoke(owner: alice, storage: s, relays: Wire().relays())
        let frames = ChainReannounceFrame.frames(for: try s.loadIssuedChains())
        let removed = frames.compactMap { f -> UInt8? in
            if case let .deregister(row, .remove) = f { return row.baseChainID[0] }
            return nil
        }
        #expect(Set(removed) == [1, 2, 3])
    }

    @Test("without a database nothing happens")
    func withoutStorage() {
        let wire = Wire()
        #expect(ChainRevocation.revoke(owner: alice, storage: nil, relays: wire.relays()).isEmpty)
        #expect(wire.frames.isEmpty)
    }

    // MARK: - The store entry points

    private func storeWithContacts() throws -> (ChatStore, SQLiteStorage) {
        let s = try makeStorage()
        let store = ChatStore()
        for id in [alice, bob] {
            store.state.contacts.append(Contact(identityPub: id, displayName: "C", sessionEstablished: true, addedAt: Date()))
        }
        seeded(s)
        return (store, s)
    }

    @Test("blocking a contact revokes its chains, unblocking changes nothing in the register")
    func blockAndUnblock() throws {
        defer { SQLiteStorage._resetForTesting() }
        let (store, s) = try storeWithContacts()
        store.blockIdentity(alice, syncToSiblings: false)
        #expect(try states(s) == [1: .revoked, 2: .revoked, 3: .revoked, 4: .active])
        let before = try s.loadIssuedChains()
        store.unblockIdentity(alice, syncToSiblings: false)
        #expect(try s.loadIssuedChains() == before)
    }

    @Test("blocking someone who is no longer a contact still revokes what was issued to them")
    func blockWithoutContactRow() throws {
        defer { SQLiteStorage._resetForTesting() }
        let (store, s) = try storeWithContacts()
        store.state.contacts.removeAll { $0.identityPub == alice }
        store.blockIdentity(alice, syncToSiblings: false)
        #expect(try states(s)[2] == .revoked)
    }

    @Test("removing a contact revokes its chains, and the register outlives the contact row")
    func removeContact() throws {
        defer { SQLiteStorage._resetForTesting() }
        let (store, s) = try storeWithContacts()
        store.deleteContact(store.state.contacts[0], syncToSiblings: false)
        #expect(store.state.contacts.count == 1)
        #expect(try states(s) == [1: .revoked, 2: .revoked, 3: .revoked, 4: .active])
    }

    @Test("a sibling's block and removal go through the same functions")
    func siblingPaths() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("pizzini")
        let sync = try String(contentsOf: root.appendingPathComponent("Devices/ChatStore+SiblingSync.swift"), encoding: .utf8)
        #expect(sync.contains("blockIdentity(identity, syncToSiblings: false)"))
        #expect(sync.contains("deleteContact(state.contacts[idx], syncToSiblings: false)"))
        // A removal for a contact this device no longer has still withdraws what was issued to it.
        let removal = sync.range(of: "case .contactRemoved(let identity)").map { String(sync[$0.lowerBound...].prefix(500)) } ?? ""
        #expect(removal.contains("revokeIssuedChains(of: identity)"))
    }

    @Test("removing a device revokes the chain issued to it, for our own devices and for a contact's")
    func deviceRemovalWiring() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("pizzini")
        let devices = try String(contentsOf: root.appendingPathComponent("Devices/ChatStore+Devices.swift"), encoding: .utf8)
        #expect(devices.contains("revokeIssuedChains(of: owner, device: d)"))
        #expect(devices.contains("revokeIssuedChains(of: own, device: d)"))
    }

    @Test("our own identity is never revoked as a whole")
    func ownIdentityGuard() throws {
        defer { SQLiteStorage._resetForTesting() }
        let s = try makeStorage()
        let store = ChatStore()
        store.myIdentityPublicCached = alice
        seeded(s)
        store.revokeIssuedChains(of: alice)
        #expect(try states(s)[2] == .active)
        store.revokeIssuedChains(of: alice, device: 2)
        #expect(try states(s)[3] == .revoked)
    }

    @Test("the emergency wipe sends no chain frames")
    func wipeStaysSilent() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("pizzini")
        let store = try String(contentsOf: root.appendingPathComponent("ChatStore.swift"), encoding: .utf8)
        guard let start = store.range(of: "    func duressWipe() {") else { Issue.record("duressWipe not found"); return }
        let rest = store[start.upperBound...]
        let end = rest.range(of: "\n    }\n")?.lowerBound ?? rest.endIndex
        let body = String(rest[..<end])
        #expect(!body.contains("revokeIssuedChains"))
        #expect(!body.contains("ChainRevocation"))
        #expect(!body.contains("sendDeregisterChain"))
        #expect(!body.contains("deleteContact(") && !body.contains("blockIdentity("))
    }
}
