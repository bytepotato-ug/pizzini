import CryptoKit
import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// Post-quantum device lists, device keys and group signatures (docs/PROTOCOL.md 11.12 and 13.10), from the app's side: the
/// attestation object and the group block the Rust core makes, checked here with Apple CryptoKit `MLDSA65` (iOS and macOS 26 and
/// later); a CryptoKit key used as `Q_dev` through the signing callback (the path a Secure Enclave key takes); the version 3
/// codecs and the rule that a group stays on its version; and the host path of a device list that needs its attestation.
/// CryptoKit traps on some malformed input instead of throwing: only values of the right length ever reach it.
@MainActor
@Suite("Post-quantum device lists and group signatures", .serialized)
struct PQListsTests {
    private static let listContext = Data("pizzini.pq.list.v1".utf8)
    private static let listKeyContext = Data("pizzini.pq.listkey.v1".utf8)
    private static let groupDevContext = Data("pizzini.pq.group.dev.v1".utf8)

    private func chat(_ text: String) -> Data { Data([RelayClient.InnerEnvelopeKind.chat.rawValue]) + Data(text.utf8) }

    /// Alice and Bob scanned each other's cards (`?q=` pinned), have a session and exchanged a few envelopes, so each announced it
    /// understands attestations (tail record 9) and each holds the other's certificate.
    private func pair() throws -> (alice: Session, bob: Session, aliceId: Data, bobId: Data) {
        let alice = try Session(), bob = try Session()
        let aliceId = try alice.identityPublic(), bobId = try bob.identityPublic()
        try alice.registerPeer(peerIdentity: bobId)
        try bob.registerPeer(peerIdentity: aliceId)
        #expect(alice.pinPQFingerprint(identity: bobId, fingerprint: try #require(bob.ownPQFingerprint)))
        #expect(bob.pinPQFingerprint(identity: aliceId, fingerprint: try #require(alice.ownPQFingerprint)))
        try alice.initiateSession(peerIdentity: bobId, bundle: try bob.publishBundle(for: aliceId))
        _ = try bob.decryptSealed(try alice.encryptSealed(peer: bobId, messageId: Data(repeating: 1, count: 16), plaintext: chat("one")))
        for i in 0..<3 {
            _ = try alice.decryptSealed(try bob.encryptSealed(peer: aliceId, messageId: Data(repeating: UInt8(0x10 + i), count: 16), plaintext: chat("r\(i)")))
            _ = try bob.decryptSealed(try alice.encryptSealed(peer: bobId, messageId: Data(repeating: UInt8(0x20 + i), count: 16), plaintext: chat("m\(i)")))
        }
        return (alice, bob, aliceId, bobId)
    }

    /// Device 1 of `session` signs its list (plus the given extra devices) and attests it.
    private func publish(_ session: Session, extra: [(UInt8, Data)] = []) throws -> (list: Data, object: Data) {
        let own = try session.identityPublic()
        var entries = [DeviceList.Entry(id: 1, addedAt: 1_700_000_000, devicePub: try session.devicePublic())]
        entries += extra.map { DeviceList.Entry(id: $0.0, addedAt: 1_700_000_001, devicePub: $0.1) }
        let signed = try SignedDeviceList.sign(counter: session.nextListCounter(), entries: entries, with: session)
        try session.applyDeviceList(owner: own, signed: signed.encode())
        return (signed.encode(), try #require(session.signPQAttestation(list: signed.encode())))
    }

    private struct Parsed {
        let list: Data
        let devices: Data
        let count: Int
        let qlistPublic: Data
        let bindingSignature: Data
        let attestationSignature: Data
    }

    private func parse(_ object: Data) throws -> Parsed {
        let o = [UInt8](object)
        #expect(o[0] == 1)
        let listLen = Int(o[1]) << 8 | Int(o[2])
        var at = 3
        let list = Data(o[at..<at + listLen]); at += listLen
        let n = Int(o[at]); at += 1
        let devices = Data(o[at..<at + 33 * n]); at += 33 * n
        let pk = Data(o[at..<at + 1952]); at += 1952
        #expect(Int(o[at]) << 8 | Int(o[at + 1]) == 3309); at += 2
        let lc = Data(o[at..<at + 3309]); at += 3309
        #expect(Int(o[at]) << 8 | Int(o[at + 1]) == 3309); at += 2
        let att = Data(o[at..<at + 3309]); at += 3309
        #expect(at == o.count, "nothing after the last field")
        return Parsed(list: list, devices: devices, count: n, qlistPublic: pk, bindingSignature: lc, attestationSignature: att)
    }

    @Test("the attestation of the core verifies in CryptoKit, and a contact that pins it takes only attested lists from then on")
    @available(iOS 26.0, macOS 26.0, *)
    func attestationCryptoKitAndCore() throws {
        let (alice, bob, aliceId, _) = try pair()
        let (list, object) = try publish(alice)
        let p = try parse(object)
        #expect(p.list == list && p.count == 1 && object.count > 8_500 && object.count < 16_000)
        // att_sig: Q_list over F || identity || SHA-256(list) || n || n x (id || H(Q_dev)).
        let fp = try #require(alice.ownPQFingerprint)
        var input = fp + aliceId + Data(SHA256.hash(data: p.list)) + Data([UInt8(p.count)]) + p.devices
        let key = try MLDSA65.PublicKey(rawRepresentation: p.qlistPublic)
        #expect(key.isValidSignature(p.attestationSignature, for: input, context: Self.listContext))
        input[input.startIndex] ^= 1
        #expect(!key.isValidSignature(p.attestationSignature, for: input, context: Self.listContext), "F is part of what is signed")
        // The device hash names the Q_dev of device 1.
        let devKey = try #require(alice.ownPQDevicePublic)
        let hash = Data(SHA256.hash(data: Data("pizzini.pq-dev-hash.v1".utf8) + devKey))
        #expect(p.devices == Data([1]) + hash)
        // lc_sig: Q_id over F || identity || Q_list public key, under the Q_id the certificate carries.
        let cert = try #require(alice.pqCertificateForDelivery(peer: try bob.identityPublic()))
        let qid = try MLDSA65.PublicKey(rawRepresentation: Data(cert[34..<(34 + 1952)]))
        #expect(qid.isValidSignature(p.bindingSignature, for: fp + aliceId + p.qlistPublic, context: Self.listKeyContext))
        // The core takes it, and the list inside is the one adopted.
        let wire = try bob.stagePQDeviceList(owner: aliceId, object: object)
        #expect(wire == list)
        try bob.applyDeviceList(owner: aliceId, signed: wire)
        #expect(bob.pqListStatus(peer: aliceId) == Session.PQListStatus(level: 2, required: true))
        #expect(bob.pqListFingerprint(peer: aliceId) == Data(SHA256.hash(data: p.qlistPublic)))
        #expect(bob.pqListDevices(peer: aliceId).map(\.id) == [1] && bob.pqListDevices(peer: aliceId).allSatisfy(\.hasDeviceKey))
        // One flipped byte, anywhere, is refused and changes nothing.
        for at in [5, 400, 2_500, 6_000, object.count - 10] {
            var bad = object
            bad[at] ^= 1
            #expect(throws: (any Error).self) { try bob.stagePQDeviceList(owner: aliceId, object: bad) }
        }
        // A newer classical list without its attestation is not adopted (quietly), the attested copy is.
        let second = try publish(alice, extra: [(2, try Session().devicePublic())])
        #expect(throws: CryptoCoreError.listStale) { try bob.applyDeviceList(owner: aliceId, signed: second.list) }
        #expect(bob.peerListCounter(identity: aliceId) != SignedDeviceList.decode(second.list)?.list.counter)
        try bob.applyDeviceList(owner: aliceId, signed: try bob.stagePQDeviceList(owner: aliceId, object: second.object))
        #expect(bob.peerListCounter(identity: aliceId) == SignedDeviceList.decode(second.list)?.list.counter)
        #expect(bob.pqListDevices(peer: aliceId).map(\.id) == [1, 2] && bob.pqListDevices(peer: aliceId).map(\.hasDeviceKey) == [true, false])
        // The old object is a replay.
        #expect(throws: CryptoCoreError.listStale) { try bob.stagePQDeviceList(owner: aliceId, object: object) }
    }

    @Test("a group block of the core verifies in CryptoKit under both keys, and is bound to its kind and its content")
    @available(iOS 26.0, macOS 26.0, *)
    func groupBlockCryptoKit() throws {
        let (alice, bob, aliceId, bobId) = try pair()
        let (_, object) = try publish(alice)
        try bob.applyDeviceList(owner: aliceId, signed: try bob.stagePQDeviceList(owner: aliceId, object: object))
        #expect(alice.pqGroupReady && bob.pqGroupCapable(peer: aliceId))
        let prefix = Data((0..<300).map { UInt8(truncatingIfNeeded: $0 &* 7) })
        let block = try #require(alice.pqSignGroup(.op, prefix: prefix))
        #expect(block.count == GroupOp.pqBlockSize && PQGroupBlock.isWellFormed(block))
        #expect(bob.pqVerifyGroup(operatorIdentity: aliceId, kind: .op, prefix: prefix, block: block) == .valid)
        // Q_dev of device 1: sig over kind || F || prefix || H(public key), context "pizzini.pq.group.dev.v1".
        let b = [UInt8](block)
        let devPk = Data(b[(2 + 3309 + 2)..<(2 + 3309 + 2 + 1952)])
        let devSig = Data(b[(2 + 3309 + 2 + 1952 + 2)...])
        let fp = try #require(alice.ownPQFingerprint)
        let hash = Data(SHA256.hash(data: Data("pizzini.pq-dev-hash.v1".utf8) + devPk))
        let key = try MLDSA65.PublicKey(rawRepresentation: devPk)
        #expect(key.isValidSignature(devSig, for: Data([1]) + fp + prefix + hash, context: Self.groupDevContext))
        #expect(!key.isValidSignature(devSig, for: Data([2]) + fp + prefix + hash, context: Self.groupDevContext), "the kind is signed")
        // Kind, content, operator and shape are all checked by the core.
        #expect(bob.pqVerifyGroup(operatorIdentity: aliceId, kind: .bootstrap, prefix: prefix, block: block) == .invalid)
        #expect(bob.pqVerifyGroup(operatorIdentity: aliceId, kind: .op, prefix: prefix + [0], block: block) == .invalid)
        #expect(bob.pqVerifyGroup(operatorIdentity: aliceId, kind: .op, prefix: prefix, block: block.dropLast()) == .invalid)
        #expect(bob.pqVerifyGroup(operatorIdentity: bobId, kind: .op, prefix: prefix, block: block) == .needMaterial, "Alice's block is not Bob's, and Bob holds no attestation of his own account")
        let stranger = try Session()
        #expect(stranger.pqVerifyGroup(operatorIdentity: aliceId, kind: .op, prefix: prefix, block: block) == .needMaterial)
        // Device 2 cannot sign: it holds neither Q_list nor an attestation that names its Q_dev.
        let linked = try Session(identitySeed: try alice.identityKeypairBytes())
        try linked.setLocalDevice(2)
        #expect(linked.pqSignGroup(.op, prefix: prefix) == nil && !linked.pqGroupReady)
    }

    @Test("a CryptoKit key registered as Q_dev signs through the callback: attested, and accepted by the core")
    @available(iOS 26.0, macOS 26.0, *)
    func externalDeviceKey() throws {
        let (alice, bob, aliceId, _) = try pair()
        let first = try publish(alice)
        try bob.applyDeviceList(owner: aliceId, signed: try bob.stagePQDeviceList(owner: aliceId, object: first.object))
        let software = try #require(alice.ownPQDevicePublic)
        // The key a Secure Enclave would hold: here a CryptoKit software key behind the same closure.
        let hardware = try MLDSA65.PrivateKey()
        let publicKey = hardware.publicKey.rawRepresentation
        #expect(alice.setPQDeviceSigner(publicKey: publicKey, sign: { message, context in try? hardware.signature(for: message, context: context) }))
        #expect(alice.ownPQDevicePublic == publicKey && publicKey != software)
        #expect(alice.ownPQAttestationStale, "the attestation names the old key")
        #expect(!alice.pqGroupReady, "and a group object would not verify against it")
        let second = try publish(alice)
        #expect(!alice.ownPQAttestationStale && alice.pqGroupReady)
        try bob.applyDeviceList(owner: aliceId, signed: try bob.stagePQDeviceList(owner: aliceId, object: second.object))
        let prefix = Data("a group object".utf8)
        let block = try #require(alice.pqSignGroup(.bootstrap, prefix: prefix))
        #expect(bob.pqVerifyGroup(operatorIdentity: aliceId, kind: .bootstrap, prefix: prefix, block: block) == .valid)
        #expect(Data([UInt8](block)[(2 + 3309 + 2)..<(2 + 3309 + 2 + 1952)]) == publicKey, "the block carries the registered key")
        // A callback that fails is a failure to sign, not a crash and not a wrong signature.
        #expect(alice.setPQDeviceSigner(publicKey: publicKey, sign: { _, _ in nil }))
        #expect(alice.pqSignGroup(.op, prefix: prefix) == nil)
        // Back to the software key.
        #expect(alice.setPQDeviceSigner(publicKey: nil, sign: nil))
        #expect(alice.ownPQDevicePublic == software)
    }

    private final class Items: DBKeyItemStore {
        var rows: [String: Data] = [:]
        func lookup(account: String) -> KeychainLookup { rows[account].map { .found($0) } ?? .notFound }
        func write(_ data: Data, account: String) -> Bool { rows[account] = data; return true }
        func delete(account: String) -> Bool { rows[account] = nil; return true }
    }

    @Test("the Secure Enclave key, where this machine has one, is made once, reloaded from its handle, and signs for the core")
    @available(iOS 26.0, macOS 26.0, *)
    func secureEnclaveKeyWhereThereIsOne() throws {
        let items = Items()
        // A simulator, a runner without an enclave, or a refusal: nothing to test, and the core keeps its software key (shown above).
        guard SecureEnclave.isAvailable, let first = PQDeviceKeyProvider.secureEnclaveSigner(items: items) else { return }
        #expect(first.publicKey.count == PQDeviceKeyProvider.publicKeyLength)
        #expect(items.rows[PQDeviceKeyProvider.keychainAccount] != nil, "only the opaque handle is stored")
        let message = Data("signed in the enclave".utf8), context = Data("pizzini.pq.group.dev.v1".utf8)
        let sig = try #require(first.sign(message, context))
        #expect(sig.count == PQDeviceKeyProvider.signatureLength)
        #expect(MLDSA65Core.verify(publicKey: first.publicKey, message: message, context: context, signature: sig), "the core verifies what the enclave signs")
        #expect(first.sign(message, Data(repeating: 0, count: 256)) == nil, "a context over 255 bytes never reaches CryptoKit")
        // The next start loads the same key from the handle.
        let second = try #require(PQDeviceKeyProvider.secureEnclaveSigner(items: items))
        #expect(second.publicKey == first.publicKey)
        // A damaged handle is replaced, not trusted and not a crash.
        items.rows[PQDeviceKeyProvider.keychainAccount] = Data([1, 2, 3])
        let third = try #require(PQDeviceKeyProvider.secureEnclaveSigner(items: items))
        #expect(third.publicKey != first.publicKey)
        // And it is the Q_dev of a session: the core signs a group block with it.
        let session = try Session()
        #expect(session.setPQDeviceSigner(publicKey: third.publicKey, sign: third.sign))
        #expect(session.ownPQDevicePublic == third.publicKey)
        PQDeviceKeyProvider.forget(items: items)
        #expect(items.rows.isEmpty)
    }

    private func dummyBlock() -> Data {
        var d = Data()
        for len in [3309, 1952, 3309] { d.append(contentsOf: [UInt8(len >> 8), UInt8(len & 0xFF)]); d.append(Data(repeating: 0xAB, count: len)) }
        return d
    }

    private func op(version: UInt8, pq: Data?, epoch: UInt64 = 1, parent: Data, kind: GroupOpKind = .rename(newName: "x"), operatorId: Data) -> GroupOp {
        GroupOp(groupId: Data(repeating: 1, count: 16), epoch: epoch, parentDigest: parent, operatorIdentity: operatorId, timestampMillis: 5,
                priorMemberSetRoot: Data(repeating: 2, count: 32), kind: kind, signature: Data(repeating: 3, count: 64), version: version, pq: pq)
    }

    @Test("version 3 operations and bootstraps round trip, are strict, and a group stays on its version")
    func versionThreeCodecAndRules() throws {
        let a = Data([5] + (0..<32).map { UInt8($0 + 1) }), b = Data([5] + (0..<32).map { UInt8($0 + 60) })
        let v3 = op(version: 3, pq: dummyBlock(), parent: Data(repeating: 9, count: 32), operatorId: a)
        let wire = try v3.encoded()
        #expect(wire.count == (try v3.encodedPrefix()).count + GroupOp.pqBlockSize)
        #expect(GroupOp.decode(wire) == v3)
        #expect(try v3.digest() != (try op(version: 3, pq: dummyBlock().map { $0 }.reversed().reduce(into: Data()) { $0.append($1) }, parent: Data(repeating: 9, count: 32), operatorId: a)).digest(), "the block is part of the digest")
        // Strict: a version without or with the wrong block, a block of the wrong shape, trailing bytes.
        #expect(throws: GroupOpError.self) { try op(version: 3, pq: nil, parent: Data(repeating: 9, count: 32), operatorId: a).encoded() }
        #expect(throws: GroupOpError.self) { try op(version: 2, pq: dummyBlock(), parent: Data(repeating: 9, count: 32), operatorId: a).encoded() }
        #expect(GroupOp.decode(wire + [0]) == nil && GroupOp.decode(wire.dropLast()) == nil)
        var shape = wire
        shape[shape.count - GroupOp.pqBlockSize + 1] ^= 1
        #expect(GroupOp.decode(shape) == nil, "a length field that is not the signature length")
        var other = wire
        other[0] = 4
        #expect(GroupOp.decode(other) == nil, "an unknown version")
        // A bootstrap likewise.
        let member = GroupMember(peerId: a, displayName: "A", role: .admin, joinedAtEpoch: 0, status: .active, addedBy: nil)
        let boot = GroupBootstrap(groupId: Data(repeating: 1, count: 16), displayName: "G", members: [member], currentEpoch: 3,
                                  lastOpDigest: Data(repeating: 4, count: 32), operatorIdentity: a, timestampMillis: 7,
                                  memberSetRoot: ChatGroup.memberSetRoot(of: [member]), signature: Data(repeating: 5, count: 64),
                                  version: 3, pq: dummyBlock())
        let bootWire = try boot.encoded()
        #expect(GroupBootstrap.decode(bootWire) == boot)
        #expect(GroupBootstrap.decode(bootWire.dropLast()) == nil)
        let invited = try #require(boot.intoChatGroup(localIdentityPub: a))
        #expect(invited.pq, "a snapshot of a version 3 group is a version 3 group")

        // A version 3 Create makes a version 3 group; a version 2 object is refused there, and the other way round.
        let create3 = GroupOp(groupId: Data(repeating: 1, count: 16), epoch: 0, parentDigest: GroupOp.zeroParentDigest, operatorIdentity: a, timestampMillis: 5,
                              priorMemberSetRoot: ChatGroup.memberSetRoot(of: []),
                              kind: .create(name: "g", initialMembers: [GroupOpInitialMember(peerId: a, role: .admin, displayName: ""), GroupOpInitialMember(peerId: b, role: .member, displayName: "")]),
                              signature: Data(repeating: 3, count: 64), version: 3, pq: dummyBlock())
        let createWire = try create3.encoded()
        var g3 = try #require(ChatGroup.create(fromCreate: create3, signedBytes: createWire, localIdentityPub: a))
        #expect(g3.pq)
        let parent = Blake3.hash(createWire)
        let v2op = op(version: 2, pq: nil, parent: parent, operatorId: a)
        #expect(g3.apply(v2op) == .rejectedMalformed("group version mismatch"), "no downgrade")
        let create2 = GroupOp(groupId: Data(repeating: 1, count: 16), epoch: 0, parentDigest: GroupOp.zeroParentDigest, operatorIdentity: a, timestampMillis: 5,
                              priorMemberSetRoot: ChatGroup.memberSetRoot(of: []),
                              kind: .create(name: "g", initialMembers: [GroupOpInitialMember(peerId: a, role: .admin, displayName: ""), GroupOpInitialMember(peerId: b, role: .member, displayName: "")]),
                              signature: Data(repeating: 3, count: 64))
        var g2 = try #require(ChatGroup.create(fromCreate: create2, signedBytes: try create2.encoded(), localIdentityPub: a))
        #expect(!g2.pq)
        #expect(g2.apply(op(version: 3, pq: dummyBlock(), parent: Blake3.hash(try create2.encoded()), operatorId: a)) == .rejectedMalformed("group version mismatch"), "no upgrade")
    }

    @Test("the version of a group is stored in the recipients column, and a version 2 group is written exactly as before")
    func groupVersionIsStored() throws {
        SQLiteStorage._resetForTesting()
        let path = NSTemporaryDirectory() + "pizzini-pqgroup-\(UUID()).sqlite"
        let db = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: Data(repeating: 0xC9, count: 32))
        let me = Data([5] + (0..<32).map { UInt8($0 + 1) })
        let member = GroupMember(peerId: me, displayName: "me", role: .admin, joinedAtEpoch: 0, status: .active, addedBy: nil)
        func group(id: UInt8, pq: Bool) -> ChatGroup {
            ChatGroup(id: Data(repeating: id, count: 16), displayName: "G\(id)", members: [member], createdAt: Date(timeIntervalSince1970: 1_700_000_000), currentEpoch: 0,
                      lastOpDigest: Data(repeating: 9, count: 32), pendingOps: [], log: [], lastSeenAt: nil, lastMessageAt: nil, myCurrentDistributionId: nil,
                      memberDistributionIds: [:], sentSinceRotation: 0, lastRotatedAt: Date(timeIntervalSince1970: 1_700_000_000),
                      mySkdmRecipients: [Data([5] + Array(repeating: 7, count: 32))], recentOpDigests: ["0": Data(repeating: 9, count: 32)], pq: pq)
        }
        try db.upsertGroup(group(id: 1, pq: false))
        try db.upsertGroup(group(id: 2, pq: true))
        let loaded = try db.loadGroups()
        #expect(loaded.first { $0.id == Data(repeating: 1, count: 16) }?.pq == false)
        #expect(loaded.first { $0.id == Data(repeating: 2, count: 16) }?.pq == true)
        #expect(loaded.first { $0.id == Data(repeating: 2, count: 16) }?.mySkdmRecipients == [Data([5] + Array(repeating: 7, count: 32))], "the recipients survive the marker")
        // The same JSON-free decode default: an old encoded group has no version key and is version 2.
        let json = try JSONEncoder().encode(group(id: 3, pq: false))
        var object = try #require(try JSONSerialization.jsonObject(with: json) as? [String: Any])
        object.removeValue(forKey: "pq")
        let old = try JSONDecoder().decode(ChatGroup.self, from: JSONSerialization.data(withJSONObject: object))
        #expect(!old.pq)
    }

    // MARK: the host path

    private struct World {
        let store: ChatStore
        let alice: Session
        let bob: Session
        let aliceId: Data
        let client: RelayClient
    }

    private func world() throws -> World {
        SQLiteStorage._resetForTesting()
        let path = NSTemporaryDirectory() + "pizzini-pqlists-\(UUID()).sqlite"
        _ = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: Data(repeating: 0xCA, count: 32))
        let store = ChatStore()
        let (alice, bob, aliceId, bobId) = try pair()
        store.session = bob
        let contact = Contact(identityPub: aliceId, displayName: "Alice", sessionEstablished: true, addedAt: Date())
        store.state.contacts.append(contact)
        Storage.upsertContact(contact)
        let client = RelayClient(
            myIdentity: bobId, myDeliveryTokenVerifyKey: try bob.deliveryTokenVerifyKey(), deviceID: 1,
            taggedSigner: { payload, tag in try? bob.identitySign(payload, contextTag: tag) },
        )
        return World(store: store, alice: alice, bob: bob, aliceId: aliceId, client: client)
    }

    private func deliver(_ w: World, kind: RelayClient.InnerEnvelopeKind, _ body: Data, id: UInt8) throws {
        let frame = try w.alice.encryptSealed(peer: try w.bob.identityPublic(), messageId: Data(repeating: id, count: 16), plaintext: Data([kind.rawValue]) + body)
        w.store.handleSealedFrame(frame, isAckFrame: false, via: w.client)
    }

    @Test("the host adopts an attested list, and a classical list alone is no longer enough for that contact")
    func hostPath() throws {
        let w = try world()
        let first = try publish(w.alice)
        try deliver(w, kind: .pqDeviceList, first.object, id: 0x41)
        let counter = SignedDeviceList.decode(first.list)?.list.counter
        #expect(w.store.devices.lists[w.aliceId]?.list.counter == counter, "adopted through the attestation, by the ordinary list handling")
        #expect(w.bob.pqListStatus(peer: w.aliceId).required)
        // A newer classical list alone: refused quietly, nothing changes, no system row about a changed key.
        let second = try publish(w.alice, extra: [(2, try Session().devicePublic())])
        let rowsBefore = w.store.state.contacts[0].log.count
        try deliver(w, kind: .deviceList, second.list, id: 0x42)
        #expect(w.store.devices.lists[w.aliceId]?.list.counter == counter)
        #expect(w.store.devices.devices(of: w.aliceId) == [1])
        #expect(w.store.state.contacts[0].log.count == rowsBefore, "a classical copy next to the attested one says nothing")
        // The attested copy is adopted, and the contact shows the new device.
        try deliver(w, kind: .pqDeviceList, second.object, id: 0x43)
        #expect(w.store.devices.devices(of: w.aliceId) == [1, 2])
        // Garbage in the kind is refused without a trace in the state.
        try deliver(w, kind: .pqDeviceList, Data(repeating: 7, count: 300), id: 0x44)
        #expect(w.store.devices.devices(of: w.aliceId) == [1, 2])
    }
}
