import CryptoKit
import Foundation
import Network
import PizziniCryptoCore
import PizziniDB
import Testing
@testable import pizzini

/// Regression tests for the security review of session refresh, snapshot,
/// backup and device transfer (docs/DEVICES-AND-BACKUP.md sections 1 and 2).
/// Each test names the finding it pins down.

/// A transport whose sends can be made to fail on demand (a connection that
/// dies right after the new phone committed).
final class FlakyTransport: TransferTransport, @unchecked Sendable {
    let inner: TransferTransport
    private let lock = NSLock()
    private var failing = false
    var failSends: Bool {
        get { lock.lock(); defer { lock.unlock() }; return failing }
        set { lock.lock(); failing = newValue; lock.unlock() }
    }
    init(_ inner: TransferTransport) { self.inner = inner }
    func send(_ data: Data) async throws {
        if failSends { throw TransferError.connectionClosed }
        try await inner.send(data)
    }
    func receive(exactly count: Int) async throws -> Data { try await inner.receive(exactly: count) }
    func close() { inner.close() }
}

@MainActor
@Suite("Backup and transfer: review fixes", .serialized)
struct BackupHardeningTests {
    // MARK: Helpers

    private func establish(
        _ payload: TransferQRPayload, _ key: Curve25519.KeyAgreement.PrivateKey, newSide: ((PipeTransport) -> TransferTransport)? = nil,
    ) async throws -> (old: TransferSecureChannel, new: TransferSecureChannel, oldT: PipeTransport, newT: PipeTransport) {
        let (oldT, newT) = PipeTransport.pair()
        let newTransport: TransferTransport = newSide?(newT) ?? newT
        async let n = TransferSecureChannel.respond(over: newTransport, staticKey: key, code: payload.code, serviceName: payload.serviceName)
        let o = try await TransferSecureChannel.initiate(over: oldT, responderStatic: payload.publicKey, code: payload.code, serviceName: payload.serviceName)
        return (o, try await n, oldT, newT)
    }

    private func export(_ f: SnapshotTests.Fixture) async throws -> [Data] {
        let plan = try SnapshotExporter.plan(db: f.old.db, kind: .transfer, attachmentsRoot: f.oldRoot)
        var chunks: [Data] = []
        _ = try await plan.produce { chunks.append($0) }
        return chunks
    }

    private func apply(_ f: SnapshotTests.Fixture, _ chunks: [Data], now: Date = Date(),
                       availableBytes: (URL) -> UInt64? = { _ in nil }) throws {
        let source = MemoryChunkSource(chunks)
        let summary = try SnapshotImporter.verify(source)
        try SnapshotImporter.apply(
            source, verified: summary, db: f.new.db, attachmentsRoot: f.newRoot,
            stagingParent: f.newRoot.deletingLastPathComponent(), now: now, availableBytes: availableBytes,
        )
    }

    private func restamp(_ chunks: [Data], edit: (inout Data) -> Void) -> [Data] {
        var stream = chunks.reduce(into: Data()) { $0.append($1) }
        stream.removeLast(SnapshotTrailer.length)
        edit(&stream)
        var h = SHA256()
        h.update(data: SnapshotTrailer.domain)
        h.update(data: stream)
        stream.append(SnapshotTag.trailer)
        stream.append(Data(h.finalize()))
        return stride(from: 0, to: stream.count, by: BackupHeader.chunkSize).map {
            stream.subdata(in: $0..<min($0 + BackupHeader.chunkSize, stream.count))
        }
    }

    private func scalar(_ db: Database, _ sql: String) throws -> Int64 {
        let s = try db.prepare(sql)
        _ = try s.step()
        return s.columnInt64(0)
    }

    private func text(_ db: Database, _ sql: String) throws -> String? {
        let s = try db.prepare(sql)
        _ = try s.step()
        return s.columnText(0)
    }

    private func freshStore() throws -> ChatStore {
        SQLiteStorage._resetForTesting()
        UserDefaults.standard.removeObject(forKey: ChatStore.transferInDoubtDefaultsKey)
        UserDefaults.standard.removeObject(forKey: ChatStore.postImportTaskDefaultsKey)
        let path = NSTemporaryDirectory() + "pizzini-hardening-\(UUID()).sqlite"
        _ = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: Data(repeating: 0xC7, count: 32))
        return ChatStore()
    }

    // MARK: 1. The old phone is offline before the snapshot (finding 1)

    @Test("1: while a transfer holds the relays, nothing can connect and nothing can encrypt")
    func holdKeepsOldPhoneOffline() throws {
        let store = try freshStore()
        defer { UserDefaults.standard.removeObject(forKey: ChatStore.transferInDoubtDefaultsKey) }
        #expect(store.session != nil)
        store.holdRelays(.transferOut)
        #expect(store.session == nil, "no session means no ratchet can advance")
        #expect(store.relays.isEmpty)
        // Every reconnect path (foreground, background refresh, network change,
        // settings) ends in connectRelay.
        store.connectRelay()
        store.reconnectAfterBackground()
        #expect(store.relays.isEmpty, "a held phone must not dial the relays")
        // The transfer failed: the phone is back with the same session object.
        store.resumeAfterFailedTransfer()
        #expect(store.session != nil)
        #expect(store.relayHolds.isEmpty)
    }

    @Test("1: the new phone stays off the relays after the import until it is released")
    func newPhoneOfflineUntilConfirmed() throws {
        let store = try freshStore()
        defer { UserDefaults.standard.removeObject(forKey: ChatStore.postImportTaskDefaultsKey) }
        store.holdRelays(.transferIn)
        store.adoptImportedSnapshot(kind: .transfer)
        #expect(store.relays.isEmpty, "the imported identity must not connect before CONFIRMED was sent")
        store.releaseRelays(.transferIn, reconnect: false)
        #expect(store.relayHolds.isEmpty)
    }

    // MARK: 2. A lost answer is not a failure (finding 2)

    @Test("2: a connection that dies after END is outcomeUnknown on the old phone, committed-unconfirmed on the new")
    func lostAnswerIsNotAFailure() async throws {
        let f = try SnapshotTests().makeFixture()
        let (payload, key) = TransferQRPayload.make()
        var flaky: FlakyTransport?
        let ch = try await establish(payload, key, newSide: { let t = FlakyTransport($0); flaky = t; return t })
        let plan = try SnapshotExporter.plan(db: f.old.db, kind: .transfer, attachmentsRoot: f.oldRoot)
        let spool = try EncryptedChunkSpool()
        var announced: Data?
        async let sent: Result<Void, Error> = {
            do {
                try await TransferSession.send(plan: plan, over: ch.old, userConfirmed: { }, beforeEnd: { announced = $0 }, progress: { _ in })
                return .success(())
            } catch { return .failure(error) }
        }()
        do {
            try await TransferSession.receive(over: ch.new, spool: spool, progress: { _ in }, importing: { }, apply: { source, summary in
                try SnapshotImporter.apply(source, verified: summary, db: f.new.db, attachmentsRoot: f.newRoot,
                                           stagingParent: f.newRoot.deletingLastPathComponent())
                flaky?.failSends = true   // the connection is reset after the commit
            })
            Issue.record("the new phone must report that the confirmation was not sent")
        } catch let e as TransferError {
            #expect(e == .confirmationNotSent)
        }
        ch.new.close()
        switch await sent {
        case .success: Issue.record("the old phone was never told")
        case .failure(let e): #expect(e as? TransferError == .outcomeUnknown, "a lost answer must not look like a failed transfer")
        }
        #expect(announced != nil)
        #expect(try f.new.loadContacts().count == 1, "the new phone did commit")
    }

    @Test("2: a late confirmation over a fresh connection is answered only for the committed hash")
    func lateConfirmation() async throws {
        let (payload, key) = TransferQRPayload.make()
        let hash = Data(repeating: 0x5A, count: 32)
        // Right hash: the old phone is told.
        let a = try await establish(payload, key)
        async let answered: Void = TransferSession.answerLateConfirmation(over: a.new, committedHash: hash)
        try await TransferSession.askForLateConfirmation(over: a.old, expectedHash: hash)
        try await answered

        // A question about another snapshot is not answered and never counts.
        let b = try await establish(payload, key)
        async let refused: Result<Void, Error> = {
            do { try await TransferSession.answerLateConfirmation(over: b.new, committedHash: hash); return .success(()) }
            catch { b.new.close(); return .failure(error) }
        }()
        do {
            try await TransferSession.askForLateConfirmation(over: b.old, expectedHash: Data(repeating: 0x01, count: 32))
            Issue.record("a wrong hash must not release the old phone")
        } catch {
            #expect(error as? TransferError == .connectionClosed)
        }
        let refusal = await refused
        if case .success = refusal { Issue.record("the new phone must not answer a wrong hash") }
    }

    @Test("2: the old phone's in-doubt state survives a relaunch and keeps the phone offline")
    func inDoubtPersists() throws {
        let store = try freshStore()
        defer { UserDefaults.standard.removeObject(forKey: ChatStore.transferInDoubtDefaultsKey) }
        store.holdRelays(.transferOut)
        store.markTransferInDoubt(.oldPhone)
        // A new launch over the same defaults.
        let relaunched = ChatStore()
        #expect(relaunched.transferInDoubt)
        #expect(relaunched.transferDoubtRole == .oldPhone)
        #expect(relaunched.relays.isEmpty, "a relaunch must not put the old phone back online")
        relaunched.resumeAfterFailedTransfer()
        #expect(!relaunched.transferInDoubt)
    }

    // MARK: 3. Restored sessions are never used (finding 3)

    @Test("3: after a restore every session is dropped, sends wait, nothing encrypts with the old ratchet")
    func restoredSessionsAreDropped() throws {
        let store = try freshStore()
        defer { UserDefaults.standard.removeObject(forKey: ChatStore.postImportTaskDefaultsKey) }
        let session = try #require(store.session)
        let peer = try Session()
        let peerId = try peer.identityPublic()
        try session.registerPeer(peerIdentity: peerId)
        try session.initiateSession(peerIdentity: peerId, bundle: try peer.publishBundle())
        var contact = Contact(identityPub: peerId, displayName: "P", sessionEstablished: true, addedAt: Date())
        contact.peerVerifyKey = Data(repeating: 0x33, count: 33)
        store.state.contacts.append(contact)
        Storage.upsertContact(contact)
        // Before: the session works.
        _ = try session.encryptSealed(peer: peerId, messageId: Data(repeating: 1, count: 16), plaintext: Data("x".utf8))

        #expect(store.invalidateRestoredSessions())

        #expect(throws: (any Error).self) {
            _ = try session.encryptSealed(peer: peerId, messageId: Data(repeating: 2, count: 16), plaintext: Data("y".utf8))
        }
        let idx = try #require(store.contactIndex(forIdentity: peerId))
        #expect(!store.state.contacts[idx].sessionEstablished)
        #expect(store.contactNeedsNewSession(store.state.contacts[idx]))
        // The drop is persisted: a session loaded from disk cannot encrypt either.
        let reloaded = try Storage.loadOrCreateSession()
        #expect(throws: (any Error).self) {
            _ = try reloaded.encryptSealed(peer: peerId, messageId: Data(repeating: 3, count: 16), plaintext: Data("z".utf8))
        }
        // The peer stays registered (the drop is not a removal).
        #expect(store.state.contacts[idx].identityPub == peerId)

        // A message typed meanwhile waits and says so.
        store.send("hello", to: store.state.contacts[idx])
        #expect(store.state.contacts[idx].log.contains { $0.kind == .system && $0.text.contains("Waiting for a new secure session") })
    }

    @Test("3: the order to drop the sessions commits with a restored backup, and the next launch carries it out")
    func restoreOrderSurvivesACrash() async throws {
        let f = try SnapshotTests().makeFixture()
        let plan = try SnapshotExporter.plan(db: f.old.db, kind: .backup, attachmentsRoot: f.oldRoot)
        var chunks: [Data] = []
        _ = try await plan.produce { chunks.append($0) }
        try apply(f, chunks)
        let pending = try RollbackGuard.metaExists(f.new.db, RollbackGuard.taskKey)
        #expect(pending, "recorded by the import itself, before anything adopts it")

        // The app died here. Open the imported database as the next launch does.
        SQLiteStorage._resetForTesting()
        UserDefaults.standard.removeObject(forKey: ChatStore.postImportTaskDefaultsKey)
        defer { UserDefaults.standard.removeObject(forKey: ChatStore.postImportTaskDefaultsKey) }
        let path = f.newRoot.deletingLastPathComponent().appendingPathComponent("new.sqlite").path
        _ = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: Data(repeating: 0x22, count: 32))
        let store = ChatStore()
        let session = try #require(store.session)
        #expect(throws: (any Error).self) {
            _ = try session.encryptSealed(peer: f.peerId, messageId: Data(repeating: 9, count: 16), plaintext: Data("x".utf8))
        }
        #expect(UserDefaults.standard.string(forKey: ChatStore.postImportTaskDefaultsKey) == "restore")
        #expect(!Storage.rollbackRecoveryPending)
    }

    @Test("3: a transfer records no order to drop sessions")
    func transferRecordsNoOrder() async throws {
        let f = try SnapshotTests().makeFixture()
        try apply(f, try await export(f))
        let pending = try RollbackGuard.metaExists(f.new.db, RollbackGuard.taskKey)
        #expect(!pending)
    }

    @Test("3: a restore also drops the sessions to our own devices and resets every device channel")
    func siblingSessionsAreDropped() throws {
        let store = try freshStore()
        defer { UserDefaults.standard.removeObject(forKey: ChatStore.postImportTaskDefaultsKey) }
        let session = try #require(store.session)
        let own = try session.identityPublic()
        let sibling = try Session(identitySeed: try session.identityKeypairBytes())
        try sibling.setLocalDevice(2)
        try sibling.registerPeer(peerIdentity: own)
        try session.registerPeer(peerIdentity: own)
        let list = try SignedDeviceList.testList(
            counter: session.nextListCounter() + 1, for: session, keys: [2: try sibling.devicePublic()])
        try session.applyDeviceList(owner: own, signed: list.encode())
        try sibling.applyDeviceList(owner: own, signed: list.encode())
        try session.initiateSession(
            peerIdentity: Session.peerReference(identity: own, device: 2), bundle: try sibling.publishBundle(for: own))
        _ = try session.encryptSealed(peer: own, device: 2, messageId: Data(repeating: 1, count: 16), plaintext: Data("x".utf8))
        let contactDevice = try Session().identityPublic()
        for (identity, device) in [(own, UInt8(2)), (contactDevice, UInt8(3))] {
            store.mutateDeviceChannel(identity, device) {
                $0.sessionEstablished = true
                $0.lastChainServedAt = Date()
                $0.lastBundleServedAt = Date()
            }
        }

        #expect(store.invalidateRestoredSessions())

        #expect(throws: (any Error).self) {
            _ = try session.encryptSealed(peer: own, device: 2, messageId: Data(repeating: 2, count: 16), plaintext: Data("y".utf8))
        }
        let saved = Storage.loadDeviceDirectory().channels
        #expect(saved.count == 2, "the rows stay")
        #expect(saved.values.allSatisfy {
            !$0.sessionEstablished && $0.outboundChain == nil && $0.lastChainServedAt == nil && $0.lastBundleServedAt == nil
        })
    }

    // MARK: 4/5. Number check and garbage connections (findings 4, 5)

    @Test("5: ten failed connection attempts stop the listener, fewer do not")
    func failedAttemptCap() {
        var c = FailedAttemptCounter()
        for _ in 0..<(FailedAttemptCounter.defaultLimit - 1) {
            let stop = c.recordFailure()
            #expect(!stop)
        }
        let last = c.recordFailure()
        #expect(last)
    }

    @Test("5: a garbage connection does not spoil the handshake for the real old phone")
    func garbageThenRealHandshake() async throws {
        let (payload, key) = TransferQRPayload.make()
        // A stranger sends junk of a plausible length; the handshake fails for it.
        let (junkOld, junkNew) = PipeTransport.pair()
        try await junkOld.send(Data([0x00, 0x30]) + Data(repeating: 0xAB, count: 48))
        await #expect(throws: TransferError.handshakeFailed) {
            _ = try await TransferSecureChannel.respond(over: junkNew, staticKey: key, code: payload.code, serviceName: payload.serviceName)
        }
        // The same key material still completes a real handshake afterwards.
        let ch = try await establish(payload, key)
        #expect(ch.old.checkNumber == ch.new.checkNumber)
    }

    @Test("4/6: the transfer path rejects VPN, cellular and non-local paths")
    func pathRules() throws {
        let local = NWEndpoint.hostPort(host: .ipv4(try #require(IPv4Address("192.168.1.20"))), port: 1234)
        let publicIP = NWEndpoint.hostPort(host: .ipv4(try #require(IPv4Address("8.8.8.8"))), port: 1234)
        let service = NWEndpoint.service(name: "pz-x", type: "_t._tcp", domain: "local", interface: nil)
        func ok(_ remote: NWEndpoint?, _ endpoint: NWEndpoint? = nil, cellular: Bool = false, other: Bool = false, link: Bool = true) -> Bool {
            TransferNetwork.acceptsPath(remote: remote, connectionEndpoint: endpoint, usesCellular: cellular, usesOther: other, usesLocalLink: link)
        }
        #expect(ok(local))
        #expect(!ok(local, other: true), "a private address behind a VPN tunnel is not the local network")
        #expect(!ok(local, cellular: true))
        #expect(!ok(publicIP))
        #expect(!ok(local, link: false))
        #expect(ok(nil, service), "an unresolved Bonjour service is accepted on the interface rule alone")
        #expect(!ok(nil, local), "an unresolved non-service endpoint is not")
        #expect(!ok(nil, service, other: true))
    }

    // MARK: 6. Forged settings (finding 6)

    @Test("6: a forged relay host, auto-lock value and screenshot cache are not imported")
    func settingsAreSanitized() async throws {
        let f = try SnapshotTests().makeFixture()
        try f.old.db.execute("UPDATE settings SET relay_host = 'evil.example.com', auto_lock_timeout = 'never', qr_block_effective = 1, qr_block_tested_os_version = '26.0';")
        try apply(f, try await export(f))
        #expect(try text(f.new.db, "SELECT relay_host FROM settings;") == "", "falls back to the built-in relays")
        #expect(try text(f.new.db, "SELECT auto_lock_timeout FROM settings;") == AutoLockTimeout.fiveMinutes.rawValue)
        #expect(try scalar(f.new.db, "SELECT COUNT(*) FROM settings WHERE qr_block_effective IS NULL AND qr_block_tested_os_version IS NULL;") == 1)
    }

    @Test("6: a canonical onion relay the user had is kept")
    func onionRelayKept() async throws {
        let f = try SnapshotTests().makeFixture()
        let host = try #require(RelayRegistry.trusted.first?.host)
        try f.old.db.execute("UPDATE settings SET relay_host = '\(host)';")
        try apply(f, try await export(f))
        #expect(try text(f.new.db, "SELECT relay_host FROM settings;") == host)
    }

    // MARK: 7. A table added later does not break old backups (finding 7)

    @Test("7: a snapshot of an older schema may lack a table that was added later")
    func olderSnapshotMissingTable() async throws {
        let f = try SnapshotTests().makeFixture()
        let chunks = try await export(f)
        let name = Data("action_pending".utf8)
        let older = restamp(chunks) { stream in
            // Header: magic(8) schema(4) kind(1) created(8) tableCount(2).
            stream.replaceSubrange(8..<12, with: withUnsafeBytes(of: UInt32(Schema.currentVersion - 1).bigEndian) { Data($0) })
            stream.replaceSubrange(21..<23, with: withUnsafeBytes(of: UInt16(SnapshotRules.tables.count - 1).bigEndian) { Data($0) })
            // Cut the last table: tag, name, columns, row count (no rows in the fixture).
            let at = stream.range(of: Data([SnapshotTag.table, 0x00, UInt8(name.count)]) + name)!.lowerBound
            var r = ByteReader(stream.subdata(in: (at + 1 + 2 + name.count)..<stream.count))
            let cols = Int(try! r.u16())
            for _ in 0..<cols { let n = Int(try! r.u16()); _ = try! r.take(n) }
            let rowCount = try! r.u32()
            #expect(rowCount == 0)
            let end = stream.count - r.remaining
            stream.removeSubrange(at..<end)
        }
        try apply(f, older)
        #expect(try f.new.loadContacts().count == 1)
    }

    @Test("7: a snapshot of the current schema must still carry every table")
    func currentSchemaNeedsAllTables() async throws {
        let f = try SnapshotTests().makeFixture()
        let bad = restamp(try await export(f)) { stream in
            stream.replaceSubrange(21..<23, with: withUnsafeBytes(of: UInt16(SnapshotRules.tables.count - 1).bigEndian) { Data($0) })
        }
        #expect(throws: SnapshotError.malformed("table count")) { try apply(f, bad) }
    }

    // MARK: 10. Expired ledger entries are not restored (finding 10)

    @Test("10: tombstones that already expired are not brought back by a restore")
    func expiredTombstonesStayGone() async throws {
        let f = try SnapshotTests().makeFixture()
        let author = Data(repeating: 0x44, count: 33)
        let ledger = MessageActionLedger(
            tombstones: [
                .init(scope: author, ref: Data(repeating: 1, count: 16), author: author, expiresAt: Date().addingTimeInterval(-3_600)),
                .init(scope: author, ref: Data(repeating: 2, count: 16), author: author, expiresAt: Date().addingTimeInterval(3_600)),
            ],
            pending: [],
        )
        try f.old.saveActionLedger(ledger)
        try apply(f, try await export(f))
        let restored = try f.new.loadActionLedger()
        #expect(restored.tombstones.count == 1)
        #expect(restored.tombstones.first?.ref == Data(repeating: 2, count: 16))
    }

    // MARK: 11. Wipe result and temp files (finding 11)

    @Test("11: the wipe is complete only when the backup key erase was confirmed too")
    func wipeConfirmation() {
        #expect(Storage.wipeConfirmed(keyMaterial: true, backupKey: true))
        #expect(!Storage.wipeConfirmed(keyMaterial: true, backupKey: false))
        #expect(!Storage.wipeConfirmed(keyMaterial: false, backupKey: true))
    }

    @Test("11: the wipe removes backup files, spools and import staging, and nothing else")
    func tempFilesPurged() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("pz-purge-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        for n in ["Pizzini-backup-2026-12-01-1200.pzbackup", "pizzini-spool-ABC"] {
            try Data("x".utf8).write(to: dir.appendingPathComponent(n))
        }
        let staging = dir.appendingPathComponent("pizzini-import-XYZ", isDirectory: true)
        try FileManager.default.createDirectory(at: staging, withIntermediateDirectories: true)
        try Data("y".utf8).write(to: staging.appendingPathComponent("f0"))
        try Data("keep".utf8).write(to: dir.appendingPathComponent("unrelated.txt"))
        #expect(BackupTempFiles.purge(in: [dir]) == 3)
        let left = try FileManager.default.contentsOfDirectory(atPath: dir.path)
        #expect(left == ["unrelated.txt"])
    }

    // MARK: Low findings

    @Test("low: an install that already has an outbox row or a blocked contact refuses an import")
    func requireEmptyCoversMoreTables() async throws {
        let f = try SnapshotTests().makeFixture()
        try f.new.upsertBlockedIdentity(Data(repeating: 0x55, count: 33))
        let chunks = try await export(f)
        #expect(throws: SnapshotError.notEmptyInstall) { try apply(f, chunks) }
    }

    @Test("low: the import refuses when the phone has too little free space, and the transfer is rejected before storing")
    func freeSpace() async throws {
        let f = try SnapshotTests().makeFixture()
        let chunks = try await export(f)
        #expect(throws: SnapshotError.notEnoughSpace) { try apply(f, chunks, availableBytes: { _ in 1_000 }) }
        #expect(try f.new.loadContacts().isEmpty)

        let (payload, key) = TransferQRPayload.make()
        let ch = try await establish(payload, key)
        let plan = try SnapshotExporter.plan(db: f.old.db, kind: .transfer, attachmentsRoot: f.oldRoot)
        async let sent: Result<Void, Error> = {
            do { try await TransferSession.send(plan: plan, over: ch.old, userConfirmed: { }, progress: { _ in }); return .success(()) }
            catch { return .failure(error) }
        }()
        await #expect(throws: SnapshotError.notEnoughSpace) {
            try await TransferSession.receive(over: ch.new, spool: try EncryptedChunkSpool(), progress: { _ in }, importing: { },
                                              availableSpace: { 1_000 }, apply: { _, _ in Issue.record("nothing may be applied") })
        }
        if case .failure(let e) = await sent {
            #expect(e as? TransferError == .peerRejected(TransferSession.RejectReason.notEnoughSpace.rawValue))
        } else { Issue.record("the old phone must be told") }
    }

    @Test("8: a bundle that was already used is recognised as a replay, per peer")
    func bundleReplayGuard() throws {
        let suite = "pz-bundle-guard-\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let guardrail = BundleReplayGuard(defaults: defaults)
        let peer = Data(repeating: 1, count: 33), other = Data(repeating: 2, count: 33)
        let bundle = Data(repeating: 9, count: 1_800)
        #expect(!guardrail.wasUsed(bundle, peer: peer))
        guardrail.markUsed(bundle, peer: peer)
        #expect(guardrail.wasUsed(bundle, peer: peer))
        #expect(!guardrail.wasUsed(bundle, peer: other))
        // The memory is bounded.
        for i in 0..<(BundleReplayGuard.perPeerLimit + 2) { guardrail.markUsed(Data(repeating: UInt8(i + 10), count: 100), peer: peer) }
        #expect(!guardrail.wasUsed(bundle, peer: peer), "the oldest entry was forgotten")
        // It survives a new instance over the same defaults.
        #expect(BundleReplayGuard(defaults: defaults).wasUsed(Data(repeating: UInt8(BundleReplayGuard.perPeerLimit + 11), count: 100), peer: peer))
    }

    @Test("low: post-import work is paced and stays recorded until it ran")
    func postImportRecordedUntilDone() throws {
        let store = try freshStore()
        defer { UserDefaults.standard.removeObject(forKey: ChatStore.postImportTaskDefaultsKey) }
        UserDefaults.standard.set("restore", forKey: ChatStore.postImportTaskDefaultsKey)
        // No relay is ready: nothing runs and the task is still recorded.
        store.performPostImportTasksIfNeeded()
        #expect(UserDefaults.standard.string(forKey: ChatStore.postImportTaskDefaultsKey) == "restore")
        #expect(ChatStore.postImportPacing >= 1)
    }

    // MARK: Follow-ups: held messages, group chains, resume material

    @Test("held one-to-one messages survive a relaunch of the store")
    func heldMessagesSurviveRelaunch() throws {
        let store = try freshStore()
        let session = try #require(store.session)
        let peer = try Session()
        let peerId = try peer.identityPublic()
        try session.registerPeer(peerIdentity: peerId)
        var contact = Contact(identityPub: peerId, displayName: "P", sessionEstablished: true, addedAt: Date())
        contact.peerVerifyKey = Data(repeating: 0x33, count: 33)
        store.state.contacts.append(contact)
        Storage.upsertContact(contact)
        #expect(store.invalidateRestoredSessions())
        store.send("one", to: store.state.contacts[0])
        store.send("two", to: store.state.contacts[0])
        #expect(store.heldMessageTexts(scope: contact.id.heldScope) == ["one", "two"])

        let relaunched = ChatStore()   // same database, new process state
        #expect(relaunched.heldMessageTexts(scope: contact.id.heldScope) == ["one", "two"])
        #expect(relaunched.contactNeedsNewSession(relaunched.state.contacts[0]))
    }

    @Test("a restore never reuses the restored sender-key chain: the group gets a new chain and holds messages meanwhile")
    func groupChainRenewedAfterRestore() throws {
        let store = try freshStore()
        let session = try #require(store.session)
        let myCard = try #require(store.myCard)
        let peer = try Session()
        let peerId = try peer.identityPublic()
        try session.registerPeer(peerIdentity: peerId)
        var contact = Contact(identityPub: peerId, displayName: "P", sessionEstablished: true, addedAt: Date())
        contact.peerVerifyKey = Data(repeating: 0x33, count: 33)
        store.state.contacts.append(contact)
        Storage.upsertContact(contact)

        // A group as createGroup builds it, with its own chain.
        let groupId = Data(repeating: 0x77, count: 16)
        let members = [
            GroupOpInitialMember(peerId: myCard.peerId, role: .admin, displayName: ""),
            GroupOpInitialMember(peerId: peerId, role: .member, displayName: "P"),
        ]
        let op = try #require(store.signOp(
            session: session, groupId: groupId, epoch: 0, parent: GroupOp.zeroParentDigest,
            operatorIdentity: myCard.peerId, priorMemberSetRoot: ChatGroup.memberSetRoot(of: []),
            kind: .create(name: "g", initialMembers: members),
        ))
        var group = try #require(ChatGroup.create(fromCreate: op, signedBytes: try op.encoded(), localIdentityPub: myCard.peerId))
        group.pendingInvitation = false
        let oldDist = UUID()
        _ = try session.senderKeyDistributionCreate(distributionId: oldDist)
        group.myCurrentDistributionId = oldDist
        group.memberDistributionIds[myCard.peerId] = oldDist
        if let i = group.members.firstIndex(where: { $0.peerId == myCard.peerId }) { group.members[i].status = .active }
        store.state.groups.append(group)
        Storage.upsertGroup(group)
        // Before the restore the old chain encrypts.
        _ = try session.groupEncrypt(distributionId: oldDist, plaintext: Data("x".utf8))

        #expect(store.invalidateRestoredSessions())
        #expect(store.state.groups[0].myCurrentDistributionId == nil, "the restored chain is not referenced any more")

        // A message typed now is held (persisted), not encrypted.
        #expect(store.sendGroupMessage(groupId: groupId, text: "hello group"))
        #expect(store.heldMessageTexts(scope: groupId) == ["hello group"])
        #expect(ChatStore().heldMessageTexts(scope: groupId) == ["hello group"])

        // No member has a session yet: nothing is minted.
        #expect(!store.renewGroupChainAfterRestore(groupId: groupId))
        // A member's session comes back: a NEW chain is minted and signed in.
        store.state.contacts[0].sessionEstablished = true
        #expect(store.renewGroupChainAfterRestore(groupId: groupId))
        let newDist = try #require(store.state.groups[0].myCurrentDistributionId)
        #expect(newDist != oldDist)
    }

    @Test("the transfer's resume material round-trips, expires after ten minutes and is not readable afterwards", .enabled(if: KeychainTestSupport.usable, KeychainTestSupport.skipReason))
    func resumeMaterial() throws {
        let (payload, _) = TransferQRPayload.make()
        let hash = Data(repeating: 0x42, count: 32)
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        let m = TransferResumeStore.Material(payload: payload, snapshotHash: hash, expiresAt: t0.addingTimeInterval(TransferResumeStore.lifetime))
        let data = TransferResumeStore.encode(m)
        #expect(TransferResumeStore.decode(data, now: t0.addingTimeInterval(599)) == m)
        #expect(TransferResumeStore.decode(data, now: t0.addingTimeInterval(601)) == nil)
        // Keychain: stored, loaded, erased by the wipe helper.
        TransferResumeStore.erase()
        #expect(TransferResumeStore.save(payload: payload, snapshotHash: hash))
        #expect(TransferResumeStore.load()?.snapshotHash == hash)
        #expect(TransferResumeStore.erase())
        #expect(TransferResumeStore.load() == nil)
    }
}
