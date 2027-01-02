import CryptoKit
import Foundation
import PizziniCryptoCore
import PizziniDB
import Testing
@testable import pizzini

/// Snapshot export and import (docs/PROTOCOL.md 21.1) and the transfer
/// conversation on top of it, against real SQLCipher stores and real libsignal
/// sessions.
@MainActor
@Suite("Snapshot export, import and transfer", .serialized)
struct SnapshotTests {
    // MARK: Fixture

    struct Fixture {
        let old: SQLiteStorage
        let oldRoot: URL
        let new: SQLiteStorage
        let newRoot: URL
        let me: Session
        let peer: Session
        let peerId: Data
        let attachmentBytes: Data
        let freshBlob: Data
        let peerContactId: UUID
    }

    private func tempDir() throws -> URL {
        let u = FileManager.default.temporaryDirectory.appendingPathComponent("pz-snap-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: u, withIntermediateDirectories: true)
        return u
    }

    func makeFixture() throws -> Fixture {
        SealingTestSupport.install()
        SQLiteStorage._resetForTesting()
        let dir = try tempDir()
        let old = try SQLiteStorage._bootstrapForTesting(path: dir.appendingPathComponent("old.sqlite").path, rawKey: Data(repeating: 0x11, count: 32))
        let new = try SQLiteStorage._bootstrapForTesting(path: dir.appendingPathComponent("new.sqlite").path, rawKey: Data(repeating: 0x22, count: 32))
        // `_bootstrapForTesting` makes the newest store the process-wide one, and the ChatStores that other suites
        // leave running persist their session into whatever that is. Both fixture stores are handed to the code under
        // test explicitly, so a throw-away store takes that place and the fixtures only see their own writes.
        try SQLiteStorage._bootstrapForTesting(path: dir.appendingPathComponent("unrelated.sqlite").path, rawKey: Data(repeating: 0x33, count: 32))
        let oldRoot = dir.appendingPathComponent("old-attachments", isDirectory: true)
        let newRoot = dir.appendingPathComponent("new-attachments", isDirectory: true)
        try FileManager.default.createDirectory(at: oldRoot, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: newRoot, withIntermediateDirectories: true)

        // Real libsignal state with an acknowledged session.
        let me = try Session(), peer = try Session()
        let meId = try me.identityPublic(), peerId = try peer.identityPublic()
        try me.registerPeer(peerIdentity: peerId)
        try peer.registerPeer(peerIdentity: meId)
        try me.initiateSession(peerIdentity: peerId, bundle: try peer.publishBundle())
        let m1 = try me.encryptSealed(peer: peerId, messageId: Data(repeating: 1, count: 16), plaintext: Data("hi".utf8))
        _ = try peer.decryptSealed(m1)
        let reply = try peer.encryptSealed(peer: meId, messageId: Data(repeating: 2, count: 16), plaintext: Data("hello".utf8))
        _ = try me.decryptSealed(reply)
        try old.saveDeviceStore(try me.serialize())

        // The new install already minted its own throw-away identity.
        let fresh = try Session()
        let freshBlob = try fresh.serialize()
        try new.saveDeviceStore(freshBlob)
        try new.upsertSettings(AppState())

        // App state: settings (Face ID on, onboarding done), a contact with chain cursor and serve times.
        try old.upsertSettings(AppState(
            relayHost: "", onboardingCompleted: true, biometricLockEnabled: true,
            autoLockTimeout: .fiveMinutes, attachmentPreviewMode: .inlineThumbnail, panicModeEnabled: true,
        ))
        var contact = Contact(identityPub: peerId, displayName: "Peer", sessionEstablished: true, addedAt: Date(timeIntervalSince1970: 1_700_000_000))
        contact.outboundTokenChain = HashChainToken.mintChain(length: 64)
        contact.lastChainServedAt = Date(timeIntervalSince1970: 1_700_000_100)
        contact.lastBundleServedAt = Date(timeIntervalSince1970: 1_700_000_200)
        contact.peerVerifyKey = Data(repeating: 0x33, count: 33)
        contact.verifiedAt = Date(timeIntervalSince1970: 1_700_000_300)
        try old.upsertContact(contact)
        let attachmentBytes = Data((0..<200_000).map { _ in UInt8.random(in: 0...255) })
        let rel = "incoming/abc123/photo.jpg"
        let fileURL = oldRoot.appendingPathComponent(rel)
        try FileManager.default.createDirectory(at: fileURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        try SealedFile.write(attachmentBytes, to: fileURL, root: oldRoot, key: SealingTestSupport.key)
        let text = PersistedMessage(side: .peer, text: "hello there", kind: .whisper, bytes: 5, messageId: Data(repeating: 9, count: 16))
        let att = PersistedMessage(
            side: .peer, text: "", kind: .attachment, bytes: attachmentBytes.count,
            attachment: AttachmentInfo(
                attachmentId: Data(repeating: 5, count: 16), filename: "photo.jpg", byteSize: UInt64(attachmentBytes.count),
                mime: "image/jpeg", tier: .mediaStripAndWarn, sandboxRelativePath: rel, isInbound: true,
            ),
        )
        try old.appendContactMessage(contactId: contact.id, text)
        try old.appendContactMessage(contactId: contact.id, att)
        try old.upsertBlockedIdentity(Data(repeating: 0x77, count: 33))
        return Fixture(old: old, oldRoot: oldRoot, new: new, newRoot: newRoot, me: me, peer: peer, peerId: peerId,
                       attachmentBytes: attachmentBytes, freshBlob: freshBlob, peerContactId: contact.id)
    }

    private func export(_ f: Fixture, kind: SnapshotKind = .transfer) async throws -> (chunks: [Data], hash: Data, plan: SnapshotPlan) {
        let plan = try SnapshotExporter.plan(db: f.old.db, kind: kind, attachmentsRoot: f.oldRoot)
        var chunks: [Data] = []
        let hash = try await plan.produce { chunks.append($0) }
        return (chunks, hash, plan)
    }

    private func applyToNew(_ f: Fixture, _ chunks: [Data]) throws {
        let source = MemoryChunkSource(chunks)
        let summary = try SnapshotImporter.verify(source)
        try SnapshotImporter.apply(source, verified: summary, db: f.new.db, attachmentsRoot: f.newRoot, stagingParent: f.newRoot.deletingLastPathComponent())
    }

    /// Replace the 33-byte trailer so a deliberately damaged stream still carries a valid hash.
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

    private func count(_ db: Database, _ table: String) throws -> Int64 {
        let s = try db.prepare("SELECT COUNT(*) FROM \(table);")
        _ = try s.step()
        return s.columnInt64(0)
    }

    // MARK: Round trip

    @Test("export and import carry identity, sessions, chats and files; device-bound state is rewritten")
    func roundTrip() async throws {
        let f = try makeFixture()
        let (chunks, hash, plan) = try await export(f)
        // Plan promises the exact length and every chunk but the last is full.
        #expect(chunks.dropLast().allSatisfy { $0.count == BackupHeader.chunkSize })
        #expect(chunks.reduce(0) { $0 + UInt64($1.count) } == plan.totalLength)
        #expect(UInt32(chunks.count) == plan.chunkCount)

        let source = MemoryChunkSource(chunks)
        let summary = try SnapshotImporter.verify(source)
        #expect(summary.hash == hash && summary.kind == .transfer && summary.chunkCount == chunks.count)
        try SnapshotImporter.apply(source, verified: summary, db: f.new.db, attachmentsRoot: f.newRoot, stagingParent: f.newRoot.deletingLastPathComponent())

        // Identity and sessions: the new store holds the OLD libsignal blob, not its own.
        let imported = try #require(try f.new.loadDeviceStore())
        #expect(imported == (try Session.exportBlob(try #require(try f.old.loadDeviceStore()))), "the device store leaves without its device key")
        #expect(imported != f.freshBlob)

        // Contacts: chain cursor and serve times are cleared, the rest is intact.
        let contacts = try f.new.loadContacts()
        #expect(contacts.count == 1)
        let c = try #require(contacts.first)
        #expect(c.displayName == "Peer" && c.identityPub == f.peerId && c.sessionEstablished)
        #expect(c.outboundTokenChain == nil && c.lastChainServedAt == nil && c.lastBundleServedAt == nil)
        #expect(c.peerVerifyKey == Data(repeating: 0x33, count: 33))
        #expect(c.verifiedAt != nil)
        #expect(c.log.map(\.text).contains("hello there"))
        let attRow = try #require(c.log.first { $0.kind == .attachment })
        #expect(attRow.attachment?.sandboxRelativePath == "incoming/abc123/photo.jpg")

        // Settings: preferences travel, the device-bound Face ID flag and "onboarding done" do not.
        let s = try #require(try f.new.loadSettings())
        #expect(s.autoLockTimeout == .fiveMinutes && s.panicModeEnabled)
        #expect(!s.biometricLockEnabled && !s.onboardingCompleted)
        #expect(try f.new.loadBlockedIdentities() == [Data(repeating: 0x77, count: 33)])

        // The attachment file arrived byte for byte, and no staging directory is left behind.
        let copiedURL = f.newRoot.appendingPathComponent("incoming/abc123/photo.jpg")
        let copied = try SealedFile.read(url: copiedURL, root: f.newRoot, key: SealingTestSupport.key)
        #expect(copied == f.attachmentBytes)
        let leftovers = try FileManager.default.contentsOfDirectory(atPath: f.newRoot.deletingLastPathComponent().path)
            .filter { $0.hasPrefix("pizzini-import-") }
        #expect(leftovers.isEmpty)

        // The imported sessions are usable: the original peer keeps talking to the "new phone".
        let restored = try Session(serialized: imported)
        #expect(try restored.identityPublic() == (try f.me.identityPublic()))
        let msg = try f.peer.encryptSealed(peer: try f.me.identityPublic(), messageId: Data(repeating: 3, count: 16), plaintext: Data("after transfer".utf8))
        #expect(try restored.decryptSealed(msg).plaintext == Data("after transfer".utf8))
        let out = try restored.encryptSealed(peer: f.peerId, messageId: Data(repeating: 4, count: 16), plaintext: Data("from the new phone".utf8))
        #expect(try f.peer.decryptSealed(out).plaintext == Data("from the new phone".utf8))
    }

    @Test("the snapshot never contains local bookkeeping or the delivery-token chain")
    func excludedState() async throws {
        let f = try makeFixture()
        try f.old.recordSessionRefreshLog(peer: f.peerId, kind: .initiated, at: Date())
        try f.old.db.execute("INSERT INTO meta (key, value) VALUES ('marker-xyz', x'01');")
        // The register of issued chains is relay bookkeeping: a restored copy would register chains again that were
        // superseded or revoked since.
        let issuedID = Data(repeating: 0xC7, count: 16), issuedRoot = Data(repeating: 0xC8, count: 32)
        try f.old.recordIssuedChain(IssuedChain(
            baseChainID: issuedID, ownerIdentity: f.peerId, ownerDevice: 1, root: issuedRoot, length: 16384, stepVersion: 1,
            state: .active, issuedAt: 1000, changedAt: 1000,
        ))
        let (chunks, _, _) = try await export(f)
        let stream = chunks.reduce(into: Data()) { $0.append($1) }
        #expect(stream.range(of: issuedID) == nil && stream.range(of: issuedRoot) == nil, "issued_chains must not travel")
        #expect(stream.range(of: Data("issued_chains".utf8)) == nil)
        for name in ["meta", "session_refresh_log", "marker-xyz"] {
            #expect(stream.range(of: Data(name.utf8)) == nil, "\(name) must not appear in the stream")
        }
        // The chain bytes written by `mintChain` (88 bytes starting with the chain id) are absent.
        let chain = try #require(try f.old.loadContacts().first?.outboundTokenChain)
        #expect(stream.range(of: HashChainToken.encodeChain(chain)) == nil)
        try applyToNew(f, chunks)
        #expect(try count(f.new.db, "session_refresh_log") == 0)
        #expect(try count(f.new.db, "issued_chains") == 0)
        let marker = try f.new.db.prepare("SELECT COUNT(*) FROM meta WHERE key = 'marker-xyz';")
        _ = try marker.step()
        #expect(marker.columnInt64(0) == 0)
    }

    @Test("a backup-kind snapshot carries its kind")
    func kind() async throws {
        let f = try makeFixture()
        let (chunks, _, _) = try await export(f, kind: .backup)
        #expect(try SnapshotImporter.verify(MemoryChunkSource(chunks)).kind == .backup)
    }

    @Test("a backup file round trip through the real encrypted file")
    func backupFileRoundTrip() async throws {
        let f = try makeFixture()
        let plan = try SnapshotExporter.plan(db: f.old.db, kind: .backup, attachmentsRoot: f.oldRoot)
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("pz-\(UUID().uuidString).pzbackup")
        defer { try? FileManager.default.removeItem(at: url) }
        let setKey = SymmetricKey(size: .bits256)
        let w = try BackupFileWriter(url: url, setKey: setKey, setSalt: Data(repeating: 6, count: 32), params: BackupCrypto.productionParams,
                                     totalPlaintextLength: plan.totalLength)
        try await plan.produce { try w.write(chunk: $0) }
        try w.finish()
        let reader = try BackupFileReader(url: url)
        reader.open(setKey: setKey)
        let summary = try SnapshotImporter.verify(reader)
        try SnapshotImporter.apply(reader, verified: summary, db: f.new.db, attachmentsRoot: f.newRoot, stagingParent: f.newRoot.deletingLastPathComponent())
        #expect(try f.new.loadDeviceStore() == (try Session.exportBlob(try #require(try f.old.loadDeviceStore()))), "the device store leaves without its device key")
        #expect(try f.new.loadContacts().count == 1)
    }

    // MARK: Verification failures (nothing is written)

    @Test("a changed byte, a dropped, duplicated or swapped chunk fail the hash check")
    func tampering() async throws {
        let f = try makeFixture()
        let (chunks, _, _) = try await export(f)
        #expect(chunks.count >= 4)
        var flipped = chunks; flipped[1][100] ^= 0x01
        var dropped = chunks; dropped.remove(at: 2)
        var dup = chunks; dup.insert(chunks[1], at: 2)
        var swapped = chunks; swapped.swapAt(1, 2)
        var truncated = chunks; truncated.removeLast()
        var shortLast = chunks; shortLast[chunks.count - 1].removeLast()
        for (name, c) in [("flip", flipped), ("drop", dropped), ("dup", dup), ("swap", swapped), ("truncate", truncated), ("short last", shortLast)] {
            #expect(throws: SnapshotError.self, "\(name)") { _ = try SnapshotImporter.verify(MemoryChunkSource(c)) }
        }
        #expect(try count(f.new.db, "contacts") == 0)
    }

    @Test("garbage and empty streams are not snapshots")
    func notASnapshot() throws {
        #expect(throws: SnapshotError.self) { _ = try SnapshotImporter.verify(MemoryChunkSource([])) }
        #expect(throws: SnapshotError.self) { _ = try SnapshotImporter.verify(MemoryChunkSource([Data(repeating: 1, count: 100)])) }
    }

    // MARK: Atomicity

    @Test("a stream with a valid hash but a bad table name changes nothing")
    func atomicBadTable() async throws {
        let f = try makeFixture()
        let (chunks, _, _) = try await export(f)
        let bad = restamp(chunks) { stream in
            let r = stream.range(of: Data("contacts".utf8))!
            stream.replaceSubrange(r, with: Data("cXntacts".utf8))
        }
        let source = MemoryChunkSource(bad)
        let summary = try SnapshotImporter.verify(source)
        #expect(throws: SnapshotError.self) {
            try SnapshotImporter.apply(source, verified: summary, db: f.new.db, attachmentsRoot: f.newRoot, stagingParent: f.newRoot.deletingLastPathComponent())
        }
        try expectUntouched(f)
    }

    @Test("a failure after every table was written (bad attachment path) rolls everything back")
    func atomicLateFailure() async throws {
        let f = try makeFixture()
        let (chunks, _, _) = try await export(f)
        let bad = restamp(chunks) { stream in
            // The file record's path comes after all tables: make it escape the sandbox ("incoming" -> "..") .
            let r = stream.range(of: Data("incoming/abc123/photo.jpg".utf8), options: .backwards)!
            stream.replaceSubrange(r, with: Data(String("../coming/abc123/photo.jpg".prefix(25)).utf8))
        }
        let source = MemoryChunkSource(bad)
        let summary = try SnapshotImporter.verify(source)
        #expect(throws: SnapshotError.self) {
            try SnapshotImporter.apply(source, verified: summary, db: f.new.db, attachmentsRoot: f.newRoot, stagingParent: f.newRoot.deletingLastPathComponent())
        }
        try expectUntouched(f)
    }

    private func expectUntouched(_ f: Fixture) throws {
        #expect(try f.new.loadDeviceStore() == f.freshBlob, "the fresh identity must still be there")
        #expect(try count(f.new.db, "contacts") == 0)
        #expect(try count(f.new.db, "messages") == 0)
        #expect(try FileManager.default.contentsOfDirectory(atPath: f.newRoot.path).isEmpty)
        let staging = try FileManager.default.contentsOfDirectory(atPath: f.newRoot.deletingLastPathComponent().path)
            .filter { $0.hasPrefix("pizzini-import-") }
        #expect(staging.isEmpty)
    }

    @Test("an install that already has data refuses an import")
    func notEmpty() async throws {
        let f = try makeFixture()
        let (chunks, _, _) = try await export(f)
        try applyToNew(f, chunks)
        #expect(throws: SnapshotError.notEmptyInstall) { try applyToNew(f, chunks) }
        #expect(try count(f.new.db, "contacts") == 1)
    }

    @Test("a snapshot from a newer schema is refused")
    func newerSchema() async throws {
        let f = try makeFixture()
        let (chunks, _, _) = try await export(f)
        let bad = restamp(chunks) { stream in
            stream.replaceSubrange(8..<12, with: Data([0, 0, 0, 99]))
        }
        let source = MemoryChunkSource(bad)
        let summary = try SnapshotImporter.verify(source)
        #expect(throws: SnapshotError.newerThanApp(snapshot: 99, app: Schema.currentVersion.asUInt32)) {
            try SnapshotImporter.apply(source, verified: summary, db: f.new.db, attachmentsRoot: f.newRoot, stagingParent: f.newRoot.deletingLastPathComponent())
        }
        try expectUntouched(f)
    }

    @Test("attachment paths: rules, and an invalid stored path is dropped on import")
    func attachmentPaths() async throws {
        #expect(SnapshotRules.isValidAttachmentPath("incoming/a1/file.pdf"))
        #expect(SnapshotRules.isValidAttachmentPath("outgoing/a1/file"))
        for bad in ["", "incoming", "incoming/a", "incoming/a/b/c", "../x/y", "incoming/../y", "incoming//y", "/etc/passwd",
                    "other/a/b", "incoming/./y", "incoming/a/..", "incoming/a\\b/c", "incoming/a/b\0"] {
            #expect(!SnapshotRules.isValidAttachmentPath(bad), "\(bad)")
        }
        let f = try makeFixture()
        try f.old.db.execute("UPDATE messages SET attachment_sandbox_path = '../../Library/secret' WHERE attachment_sandbox_path IS NOT NULL;")
        let (chunks, _, _) = try await export(f)
        try applyToNew(f, chunks)
        let s = try f.new.db.prepare("SELECT COUNT(*) FROM messages WHERE attachment_sandbox_path IS NOT NULL;")
        _ = try s.step()
        #expect(s.columnInt64(0) == 0)
        #expect(try FileManager.default.contentsOfDirectory(atPath: f.newRoot.path).isEmpty)
    }

    @Test("an attachment that vanished or changed during the export is detected")
    func sourceChanged() async throws {
        let f = try makeFixture()
        let plan = try SnapshotExporter.plan(db: f.old.db, kind: .transfer, attachmentsRoot: f.oldRoot)
        try Data(count: 10).write(to: f.oldRoot.appendingPathComponent("incoming/abc123/photo.jpg"))
        await #expect(throws: SnapshotError.sourceChanged) { try await plan.produce { _ in } }
        // A file that is missing at planning time is simply left out.
        try FileManager.default.removeItem(at: f.oldRoot.appendingPathComponent("incoming/abc123/photo.jpg"))
        let plan2 = try SnapshotExporter.plan(db: f.old.db, kind: .transfer, attachmentsRoot: f.oldRoot)
        var chunks: [Data] = []
        try await plan2.produce { chunks.append($0) }
        try applyToNew(f, chunks)
        #expect(try FileManager.default.contentsOfDirectory(atPath: f.newRoot.path).isEmpty)
    }

    // MARK: Transfer conversation

    private func channels() async throws -> (old: TransferSecureChannel, new: TransferSecureChannel, oldT: PipeTransport, newT: PipeTransport) {
        let (payload, key) = TransferQRPayload.make()
        let (oldT, newT) = PipeTransport.pair()
        async let n = TransferSecureChannel.respond(over: newT, staticKey: key, code: payload.code, serviceName: payload.serviceName)
        let o = try await TransferSecureChannel.initiate(over: oldT, responderStatic: payload.publicKey, code: payload.code, serviceName: payload.serviceName)
        return (o, try await n, oldT, newT)
    }

    @Test("transfer: the old phone is released to wipe only after the new phone committed")
    func transferHappyPath() async throws {
        let f = try makeFixture()
        let ch = try await channels()
        let plan = try SnapshotExporter.plan(db: f.old.db, kind: .transfer, attachmentsRoot: f.oldRoot)
        let spool = try EncryptedChunkSpool()
        var order: [String] = []
        async let sent: Void = TransferSession.send(plan: plan, over: ch.old, userConfirmed: { order.append("old-confirmed") }, progress: { _ in })
        try await TransferSession.receive(over: ch.new, spool: spool, progress: { _ in }, importing: { }, apply: { source, summary in
            order.append("apply")
            try SnapshotImporter.apply(source, verified: summary, db: f.new.db, attachmentsRoot: f.newRoot, stagingParent: f.newRoot.deletingLastPathComponent())
        })
        try await sent
        order.append("old-may-wipe")
        #expect(order == ["old-confirmed", "apply", "old-may-wipe"])
        #expect(try f.new.loadDeviceStore() == (try Session.exportBlob(try #require(try f.old.loadDeviceStore()))), "the device store leaves without its device key")
        #expect(try f.new.loadContacts().count == 1)
        let data = try SealedFile.read(url: f.newRoot.appendingPathComponent("incoming/abc123/photo.jpg"), root: f.newRoot, key: SealingTestSupport.key)
        #expect(data == f.attachmentBytes)
    }

    @Test("transfer: when the new phone cannot import, the old phone is told and must not wipe")
    func transferRejected() async throws {
        let f = try makeFixture()
        try applyToNew(f, try await export(f).chunks)       // the new phone is not empty
        let ch = try await channels()
        let plan = try SnapshotExporter.plan(db: f.old.db, kind: .transfer, attachmentsRoot: f.oldRoot)
        let spool = try EncryptedChunkSpool()
        async let sent: Result<Void, Error> = {
            do { try await TransferSession.send(plan: plan, over: ch.old, userConfirmed: { }, progress: { _ in }); return .success(()) }
            catch { return .failure(error) }
        }()
        await #expect(throws: SnapshotError.notEmptyInstall) {
            try await TransferSession.receive(over: ch.new, spool: spool, progress: { _ in }, importing: { }, apply: { source, summary in
                try SnapshotImporter.apply(source, verified: summary, db: f.new.db, attachmentsRoot: f.newRoot, stagingParent: f.newRoot.deletingLastPathComponent())
            })
        }
        switch await sent {
        case .success: Issue.record("the old phone must not be released")
        case .failure(let e): #expect(e as? TransferError == .peerRejected(TransferSession.RejectReason.notEmpty.rawValue))
        }
    }

    @Test("transfer: a chunk changed in flight never reaches the importer and the old phone is not released")
    func transferTamperedInFlight() async throws {
        let f = try makeFixture()
        let (payload, key) = TransferQRPayload.make()
        let (oldT, newT) = PipeTransport.pair()
        oldT.onSend = { i, d in
            guard i == 4 else { return [d] }           // 0 = handshake, 1 = begin, 2.. = chunks
            var m = d; m[m.count / 2] ^= 1; return [m]
        }
        async let n = TransferSecureChannel.respond(over: newT, staticKey: key, code: payload.code, serviceName: payload.serviceName)
        let old = try await TransferSecureChannel.initiate(over: oldT, responderStatic: payload.publicKey, code: payload.code, serviceName: payload.serviceName)
        let new = try await n
        let plan = try SnapshotExporter.plan(db: f.old.db, kind: .transfer, attachmentsRoot: f.oldRoot)
        let spool = try EncryptedChunkSpool()
        var applied = false
        async let sent: Result<Void, Error> = {
            do { try await TransferSession.send(plan: plan, over: old, userConfirmed: { }, progress: { _ in }); return .success(()) }
            catch { return .failure(error) }
        }()
        await #expect(throws: TransferError.frameAuthenticationFailed) {
            try await TransferSession.receive(over: new, spool: spool, progress: { _ in }, importing: { }, apply: { _, _ in applied = true })
        }
        new.close()
        if case .success = await sent { Issue.record("old phone must not be released") }
        #expect(!applied)
        #expect(try f.new.loadDeviceStore() == f.freshBlob)
    }

    @Test("transfer: a wrong total hash is caught before anything is imported")
    func transferWrongHash() async throws {
        let f = try makeFixture()
        let ch = try await channels()
        let (chunks, hash, plan) = try await export(f)
        var wrong = hash; wrong[0] ^= 1
        let spool = try EncryptedChunkSpool()
        var applied = false
        async let sender: Void = {
            _ = try await ch.old.receive()      // READY
            try await ch.old.send(.begin(chunkCount: plan.chunkCount, totalLength: plan.totalLength, kind: 1))
            for (i, c) in chunks.enumerated() { try await ch.old.send(.chunk(index: UInt32(i), data: c)) }
            try await ch.old.send(.end(hash: wrong))
        }()
        await #expect(throws: TransferError.hashMismatch) {
            try await TransferSession.receive(over: ch.new, spool: spool, progress: { _ in }, importing: { }, apply: { _, _ in applied = true })
        }
        _ = try? await sender
        #expect(!applied)
    }

    @Test("transfer: chunks out of order, a lying BEGIN and extra data are refused")
    func transferProtocolViolations() async throws {
        let f = try makeFixture()
        let (chunks, hash, plan) = try await export(f)
        // Out of order.
        do {
            let ch = try await channels()
            let spool = try EncryptedChunkSpool()
            async let sender: Void = {
                _ = try await ch.old.receive()
                try await ch.old.send(.begin(chunkCount: plan.chunkCount, totalLength: plan.totalLength, kind: 1))
                try await ch.old.send(.chunk(index: 1, data: chunks[1]))
            }()
            await #expect(throws: TransferError.chunkOutOfOrder) {
                try await TransferSession.receive(over: ch.new, spool: spool, progress: { _ in }, importing: { }, apply: { _, _ in })
            }
            _ = try? await sender
        }
        // BEGIN whose count does not match its length.
        do {
            let ch = try await channels()
            let spool = try EncryptedChunkSpool()
            async let sender: Void = {
                _ = try await ch.old.receive()
                try await ch.old.send(.begin(chunkCount: plan.chunkCount + 3, totalLength: plan.totalLength, kind: 1))
            }()
            await #expect(throws: TransferError.malformedFrame) {
                try await TransferSession.receive(over: ch.new, spool: spool, progress: { _ in }, importing: { }, apply: { _, _ in })
            }
            _ = try? await sender
        }
        // A short chunk in the middle.
        do {
            let ch = try await channels()
            let spool = try EncryptedChunkSpool()
            async let sender: Void = {
                _ = try await ch.old.receive()
                try await ch.old.send(.begin(chunkCount: plan.chunkCount, totalLength: plan.totalLength, kind: 1))
                try await ch.old.send(.chunk(index: 0, data: chunks[0].prefix(100)))
            }()
            await #expect(throws: TransferError.malformedFrame) {
                try await TransferSession.receive(over: ch.new, spool: spool, progress: { _ in }, importing: { }, apply: { _, _ in })
            }
            _ = try? await sender
        }
        _ = hash
    }

    @Test("the receive spool is encrypted at rest and removed")
    func spool() throws {
        let spool = try EncryptedChunkSpool()
        let secret = Data("very secret message text".utf8) + Data(repeating: 0, count: 100)
        try spool.append(secret)
        try spool.append(Data(repeating: 9, count: 50))
        let it = try spool.makeIterator()
        #expect(try it.next() == secret)
        #expect(try it.next() == Data(repeating: 9, count: 50))
        #expect(try it.next() == nil)
        // Find the file and check the plaintext is not in it.
        let dir = FileManager.default.temporaryDirectory
        let files = try FileManager.default.contentsOfDirectory(atPath: dir.path).filter { $0.hasPrefix("pizzini-spool-") }
        #expect(!files.isEmpty)
        for name in files {
            if let d = try? Data(contentsOf: dir.appendingPathComponent(name)) {
                #expect(d.range(of: Data("very secret".utf8)) == nil)
            }
        }
        spool.destroy()
        #expect(throws: SnapshotError.self) { _ = try spool.makeIterator().next() }
    }
}
