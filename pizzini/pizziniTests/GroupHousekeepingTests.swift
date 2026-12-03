import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// The host side of PROTOCOL 13.7 and 13.9 on a real `ChatStore` without relays: housekeeping that must not get lost
/// (kept in the device backlog in order), the small chunk backlog, and only device 1 signing group operations (another
/// device asks device 1, device 1 serves a request once).
@MainActor
@Suite("Group: housekeeping backlog and requests to device 1", .serialized)
struct GroupHousekeepingTests {
    private let gid = Data(repeating: 0x6B, count: 16)

    private func freshStore() throws -> ChatStore {
        SQLiteStorage._resetForTesting()
        let path = NSTemporaryDirectory() + "pizzini-grp-hk-\(UUID()).sqlite"
        _ = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: Data(repeating: 0xC8, count: 32))
        return ChatStore()
    }

    private func addContact(_ store: ChatStore, name: String = "Bob") throws -> Data {
        let id = try Session().identityPublic()
        store.state.contacts.append(Contact(identityPub: id, displayName: name))
        return id
    }

    /// A joined group of the local admin and `others`, with the own chain.
    private func addGroup(_ store: ChatStore, others: [Data]) throws {
        let session = try #require(store.session)
        let me = try #require(store.myCard).peerId
        let create = try #require(store.signOp(
            session: session, groupId: gid, epoch: 0, parent: GroupOp.zeroParentDigest, operatorIdentity: me,
            priorMemberSetRoot: ChatGroup.memberSetRoot(of: []),
            kind: .create(name: "team", initialMembers: [GroupOpInitialMember(peerId: me, role: .admin, displayName: "")]
                + others.map { GroupOpInitialMember(peerId: $0, role: .member, displayName: "x") }),
        ))
        var group = try #require(ChatGroup.create(fromCreate: create, signedBytes: try create.encoded(), localIdentityPub: me))
        group.pendingInvitation = false
        for i in group.members.indices { group.members[i].status = .active }
        store.state.groups.append(group)
        Storage.upsertGroup(group)
    }

    @Test("housekeeping to a contact without a ready channel is kept in the backlog, in order, and an unknown contact drops it")
    func housekeepingIsQueued() throws {
        let store = try freshStore()
        let peer = try addContact(store)
        let ttl = store.state.contacts[0].ttlSeconds
        let first = Data([0x08, 1, 2, 3]), second = Data([0x07, 4, 5, 6])
        #expect(store.sendHousekeepingQueued(toPeer: peer, inner: first, messageId: Data(repeating: 1, count: 16)) == .queued)
        #expect(store.sendHousekeepingQueued(toPeer: peer, inner: second, messageId: Data(repeating: 2, count: 16)) == .queued)
        let kept = Storage.backlog(peer: peer, device: 1)
        #expect(kept.map(\.inner) == [first, second], "first in, first out")
        #expect(kept.allSatisfy { $0.ttl == ttl && $0.device == 1 })
        #expect(store.sendHousekeepingQueued(toPeer: Data(repeating: 9, count: 33), inner: first, messageId: Data(repeating: 3, count: 16)) == .dropped)
        #expect(Storage.backlog(peer: peer, device: 1).count == 2)
        // A sender key counts as sent to the member once it is kept.
        #expect(store.sendHousekeepingAll(toPeer: peer, inner: first) == .queued)
        #expect(Storage.backlog(peer: peer, device: 1).count == 3)
    }

    @Test("copies of file chunks have a small backlog of their own: 32 items, counted apart from everything else")
    func chunkBudget() throws {
        let store = try freshStore()
        let peer = try addContact(store)
        // Housekeeping for the same device is not counted against the chunks and not displaced by them.
        let note = Data([0x07, 1])
        Storage.appendBacklog(peer: peer, device: 2, messageId: Data(repeating: 1, count: 16), inner: note, ttl: 3600)
        for i in 0..<40 {
            store.sendChunkToDevice(identity: peer, device: 2, plaintext: Data([0x0B, UInt8(i)]), messageId: Data(repeating: UInt8(i + 10), count: 16))
        }
        let items = Storage.backlog(peer: peer, device: 2)
        #expect(items.filter { $0.ttl == ChunkBacklog.ttl }.count == ChunkBacklog.itemsPerDevice)
        #expect(items.contains { $0.inner == note }, "the other kind of item stays")
        // A chunk over the byte budget is dropped.
        let big = Data(repeating: 0x0B, count: ChunkBacklog.bytesPerDevice)
        store.sendChunkToDevice(identity: peer, device: 3, plaintext: big, messageId: Data(repeating: 99, count: 16))
        store.sendChunkToDevice(identity: peer, device: 3, plaintext: Data([1]), messageId: Data(repeating: 98, count: 16))
        #expect(Storage.backlog(peer: peer, device: 3).isEmpty == false)
        store.sendChunkToDevice(identity: peer, device: 3, plaintext: Data([2, 2]), messageId: Data(repeating: 97, count: 16))
        let held = Storage.backlog(peer: peer, device: 3)
        #expect(held.reduce(0) { $0 + $1.inner.count } <= ChunkBacklog.bytesPerDevice)
    }

    @Test("a device other than 1 asks device 1 instead of signing, and device 1 serves a request once")
    func requestsGoToDevice1() throws {
        let store = try freshStore()
        let peer = try addContact(store)
        try addGroup(store, others: [peer])
        let own = try #require(store.myCard).peerId
        // Device 2: the same guards as a tap, then a request instead of an operation.
        store.devices.ownDevices = [.init(id: 2, name: "iPad", addedAt: Date(), isLocal: true)]
        #expect(store.renameGroup(groupId: gid, newName: "renamed"))
        #expect(store.state.groups[0].currentEpoch == 0 && store.state.groups[0].displayName == "team", "nothing was signed here")
        #expect(store.state.groups[0].log.last?.kind == .system)
        let request = try #require(store.pendingGroupRequests.first)
        #expect(request.kind == .rename(newName: "renamed") && request.groupId == gid)
        let held = try #require(Storage.backlog(peer: own, device: 1).first)
        #expect(held.ttl == 7 * 86_400)
        #expect(held.inner.first == RelayClient.InnerEnvelopeKind.accountSync.rawValue)
        let sync = try #require(AccountSync.decode(held.inner.dropFirst()))
        #expect(sync.change == .groupOpRequest(groupId: gid, requestId: request.requestId, kind: .rename(newName: "renamed")))
        // The guards still apply on device 2: no request for what is refused.
        #expect(!store.removeFromGroup(groupId: gid, peerIdentity: Data(repeating: 7, count: 33)))
        #expect(store.pendingGroupRequests.count == 1)
        // A request that arrives at a device other than 1 is ignored.
        store.serveGroupOpRequest(groupId: gid, requestId: request.requestId, kind: .rename(newName: "renamed"))
        #expect(store.state.groups[0].currentEpoch == 0)
        // Device 1 serves it once; a copy from the backlog does nothing.
        store.devices.ownDevices = []
        store.serveGroupOpRequest(groupId: gid, requestId: request.requestId, kind: .rename(newName: "renamed"))
        #expect(store.state.groups[0].currentEpoch == 1 && store.state.groups[0].displayName == "renamed")
        store.serveGroupOpRequest(groupId: gid, requestId: request.requestId, kind: .rename(newName: "again"))
        #expect(store.state.groups[0].currentEpoch == 1 && store.state.groups[0].displayName == "renamed")
        // The request ends when its effect is in the group.
        store.settleGroupRequests()
        #expect(store.pendingGroupRequests.isEmpty)
        // Device 1 applies its own guards to what it is asked: a member that is no contact is refused.
        let stranger = Data(repeating: 5, count: 33)
        store.serveGroupOpRequest(groupId: gid, requestId: Data(repeating: 1, count: 16), kind: .addMember(peerId: stranger, role: .member, displayName: "S"))
        #expect(store.state.groups[0].currentEpoch == 1)
    }

    @Test("a request waits at most 7 days")
    func requestsExpire() throws {
        let store = try freshStore()
        store.pendingGroupRequests = [
            PendingGroupRequest(groupId: gid, requestId: Data(repeating: 1, count: 16), kind: .rename(newName: "x"), createdAt: Date().addingTimeInterval(-7 * 86_400 - 5)),
            PendingGroupRequest(groupId: gid, requestId: Data(repeating: 2, count: 16), kind: .rename(newName: "y"), createdAt: Date()),
        ]
        store.settleGroupRequests()
        #expect(store.pendingGroupRequests.map(\.requestId) == [Data(repeating: 2, count: 16)])
    }

    @Test("an admin resync is sent from device 1 only, to every active member")
    func resyncFromDevice1Only() throws {
        let store = try freshStore()
        let peer = try addContact(store)
        try addGroup(store, others: [peer])
        store.devices.ownDevices = [.init(id: 2, name: "iPad", addedAt: Date(), isLocal: true)]
        #expect(!store.resyncGroup(groupId: gid))
        store.devices.ownDevices = []
        #expect(store.resyncGroup(groupId: gid))
        // The snapshot waits in the backlog of the member (no channel yet) and is a signed bootstrap.
        let held = try #require(Storage.backlog(peer: peer, device: 1).first)
        #expect(held.inner.first == RelayClient.InnerEnvelopeKind.groupBootstrap.rawValue)
        let parsed = try #require(GroupEnvelope.decodeBootstrap(held.inner.dropFirst()))
        let boot = try #require(GroupBootstrap.decode(parsed.bootstrapBytes))
        #expect(try boot.verifySignature() && boot.verifyMemberSetRoot())
    }
}
