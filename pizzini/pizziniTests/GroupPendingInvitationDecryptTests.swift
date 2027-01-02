import Foundation
import PizziniCryptoCore
import PizziniDB
import Testing
@testable import pizzini

/// While a group invitation is pending nothing from that group is decrypted or written: a contact who invites us cannot make
/// us wind a sender-key chain forward and write the session once per message. The proof is on the chain itself: a sender key
/// message that was decrypted cannot be decrypted a second time, so a ciphertext that still decrypts afterwards was never
/// touched, and the stored session did not change.
@MainActor
@Suite("Groups: a pending invitation does not decrypt")
struct GroupPendingInvitationDecryptTests {
    private func freshStore() throws -> ChatStore {
        SQLiteStorage._resetForTesting()
        let path = NSTemporaryDirectory() + "pizzini-grp-pending-\(UUID()).sqlite"
        _ = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: Data(repeating: 0xC5, count: 32))
        return ChatStore()
    }

    private struct Setup {
        let store: ChatStore
        let sender: Session
        let senderId: Data
        let dist: UUID
        let groupId: Data
    }

    /// A store with a group `sender` created, the invitation still pending, and the chain of `sender` installed.
    private func setup() throws -> Setup {
        let store = try freshStore()
        let session = try #require(store.session)
        let me = try session.identityPublic()
        let sender = try Session()
        let senderId = try sender.identityPublic()
        let groupId = Data(repeating: 0xA6, count: 16)
        let create = try realSignedCreate(
            by: sender, groupId: groupId, name: "g",
            members: [(senderId, .admin, "S"), (me, .member, "Me")],
        )
        var group = try #require(ChatGroup.create(fromCreate: create, signedBytes: create.encoded(), localIdentityPub: me))
        #expect(group.pendingInvitation)
        let dist = UUID()
        let skdm = try sender.senderKeyDistributionCreate(distributionId: dist)
        let installed = try session.senderKeyDistributionProcess(senderIdentity: senderId, skdm: skdm)
        #expect(installed == dist)
        group.setMemberDistId(dist, for: senderId)
        store.state.groups.append(group)
        return Setup(store: store, sender: sender, senderId: senderId, dist: dist, groupId: groupId)
    }

    private func storedSession() throws -> Data? {
        try #require(SQLiteStorage.shared).loadDeviceStore()
    }

    @Test("messages, actions and file chunks of a pending group are dropped before decrypting", arguments: [300, 1300])
    func nothingIsDecryptedWhilePending(count: Int) throws {
        let s = try setup()
        let session = try #require(s.store.session)
        s.store.persistSession()
        let before = try storedSession()
        let logBefore = s.store.state.groups[0].log.count

        var first: Data?
        for i in 0..<count {
            let ct = try s.sender.groupEncrypt(distributionId: s.dist, plaintext: Data("m\(i)".utf8))
            if i == 0 { first = ct }
            switch i % 3 {
            case 0:
                s.store.handleGroupChat(
                    payload: GroupEnvelope.encodeGroupChat(groupId: s.groupId, senderKeyMessage: ct),
                    fromPeer: s.senderId, pairwiseMessageId: Data(repeating: 1, count: 16),
                )
            case 1:
                s.store.handleGroupAction(
                    payload: GroupEnvelope.encodeGroupChat(groupId: s.groupId, senderKeyMessage: ct),
                    fromPeer: s.senderId, pairwiseMessageId: Data(repeating: 1, count: 16),
                )
            default:
                s.store.handleGroupFileChunk(
                    payload: GroupEnvelope.encodeGroupFileChunk(groupId: s.groupId, senderKeyMessage: ct),
                    fromPeer: s.senderId,
                )
            }
        }
        #expect(s.store.state.groups[0].log.count == logBefore, "nothing is shown for a group that is not accepted")
        #expect(try storedSession() == before, "the session is not written for them")
        // The first ciphertext never went through the chain: it still decrypts (a second decrypt of one would fail).
        let probe = try #require(first)
        #expect(try session.groupDecrypt(senderIdentity: s.senderId, ciphertext: probe) == Data("m0".utf8))

        // After the invitation is accepted the next message is decrypted and shown, however far the chain has moved on.
        s.store.state.groups[0].pendingInvitation = false
        let group = s.store.state.groups[0]
        let wrapped = try #require(GroupChatHead.wrap(
            epoch: group.currentEpoch, lastOpDigest: group.lastOpDigest, plaintext: Data("after".utf8),
        ))
        let next = try s.sender.groupEncrypt(distributionId: s.dist, plaintext: wrapped)
        s.store.handleGroupChat(
            payload: GroupEnvelope.encodeGroupChat(groupId: s.groupId, senderKeyMessage: next),
            fromPeer: s.senderId, pairwiseMessageId: Data(repeating: 2, count: 16),
        )
        #expect(s.store.state.groups[0].log.contains { $0.text == "after" })
    }
}
