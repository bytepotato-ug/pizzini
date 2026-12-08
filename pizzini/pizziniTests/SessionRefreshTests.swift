import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// Session refresh (docs/DEVICES-AND-BACKUP.md section 1, PROTOCOL.md 11.8).
@Suite("Session refresh")
struct SessionRefreshTests {
    // MARK: - Pure policy

    @Test("one attempt per ten minutes, three per day")
    func rateLimits() {
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        #expect(SessionRefreshPolicy.decide(previousAttempts: [], now: t0) == .allow)
        // Less than ten minutes after the last attempt.
        #expect(SessionRefreshPolicy.decide(previousAttempts: [t0], now: t0.addingTimeInterval(9 * 60 + 59)) == .tooSoon)
        // Exactly ten minutes later it is allowed again.
        #expect(SessionRefreshPolicy.decide(previousAttempts: [t0], now: t0.addingTimeInterval(10 * 60)) == .allow)
        // Three attempts in the last day: the fourth is refused, even when spaced out.
        let three = [t0, t0.addingTimeInterval(11 * 60), t0.addingTimeInterval(22 * 60)]
        #expect(SessionRefreshPolicy.decide(previousAttempts: three, now: t0.addingTimeInterval(40 * 60)) == .dailyLimit)
        #expect(SessionRefreshPolicy.decide(previousAttempts: three, now: t0.addingTimeInterval(23 * 3600)) == .dailyLimit)
        // After the oldest one aged out of the 24 hour window there is room again.
        #expect(SessionRefreshPolicy.decide(previousAttempts: three, now: t0.addingTimeInterval(24 * 3600 + 1)) == .allow)
    }

    @Test("incoming refresh row is shown at most once per ten minutes")
    func incomingRowLimit() {
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        #expect(SessionRefreshPolicy.mayShowIncomingRow(previousRows: [], now: t0))
        #expect(!SessionRefreshPolicy.mayShowIncomingRow(previousRows: [t0], now: t0.addingTimeInterval(599)))
        #expect(SessionRefreshPolicy.mayShowIncomingRow(previousRows: [t0], now: t0.addingTimeInterval(600)))
    }

    @Test("receiver rule: only an empty PreKey message renews the session")
    func receiverRule() {
        #expect(SessionRefreshReceiver.outcome(payload: Data(), wasPrekey: true) == .sessionRenewed)
        #expect(SessionRefreshReceiver.outcome(payload: Data(), wasPrekey: false) == .ignored)
        #expect(SessionRefreshReceiver.outcome(payload: Data([1]), wasPrekey: true) == .ignored)
    }

    @Test("the system row says the safety number did not change")
    func rowText() {
        let text = SessionRefreshPolicy.renewedRowText()
        #expect(text.contains("safety number did not change"))
        #expect(text.contains("renewed"))
    }

    // MARK: - Two real libsignal stores

    /// Bob loses his session state (a restore from an older backup, a
    /// reinstall). Alice's next message fails at the ratchet but the outer
    /// layer verified, so Bob learns who sent it. Bob refreshes; messages flow
    /// in both directions again and the identity keys are unchanged.
    @Test("a store that lost its session recovers through the refresh")
    func refreshRepairsLostSession() throws {
        let alice = try Session()
        let bob = try Session()
        let aliceId = try alice.identityPublic()
        let bobId = try bob.identityPublic()
        try bob.registerPeer(peerIdentity: aliceId)
        try alice.registerPeer(peerIdentity: bobId)
        let bobBeforeSession = try bob.serialize()

        try alice.initiateSession(peerIdentity: bobId, bundle: try bob.publishBundle())
        let first = try alice.encryptSealed(peer: bobId, messageId: Data(repeating: 1, count: 16), plaintext: Data("one".utf8))
        let got = try bob.decryptSealed(first)
        #expect(got.wasPrekey)
        let reply = try bob.encryptSealed(peer: aliceId, messageId: Data(repeating: 2, count: 16), plaintext: Data("reply".utf8))
        #expect(try alice.decryptSealed(reply).wasPrekey == false)
        let lost = try alice.encryptSealed(peer: bobId, messageId: Data(repeating: 3, count: 16), plaintext: Data("lost".utf8))

        let bob2 = try Session(serialized: bobBeforeSession)
        // The backup was made after the pair key existed (PROTOCOL 11.10): Alice already requires it from Bob. A backup from
        // before it would need a QR scan, see ChatStorePairKeyTests.
        try bob.sharePairState(with: bob2)
        do {
            _ = try bob2.decryptSealed(lost)
            Issue.record("decrypt must fail")
        } catch CryptoCoreError.ratchetFailure(let peer, let device) {
            #expect(peer == aliceId)
        }

        // The refresh: fetch Alice's bundle, new PreKey session, empty-body kind.
        try bob2.initiateSession(peerIdentity: aliceId, bundle: try alice.publishBundle(for: bobId))
        var inner = Data([RelayClient.InnerEnvelopeKind.sessionRefresh.rawValue])
        let refresh = try bob2.encryptSealed(peer: aliceId, messageId: Data(repeating: 4, count: 16), plaintext: inner)
        let seen = try alice.decryptSealed(refresh)
        #expect(seen.wasPrekey)
        #expect(seen.peer == bobId)
        #expect(SessionRefreshReceiver.outcome(payload: Data(seen.plaintext.dropFirst()), wasPrekey: seen.wasPrekey) == .sessionRenewed)

        let after = try alice.encryptSealed(peer: bobId, messageId: Data(repeating: 5, count: 16), plaintext: Data("after".utf8))
        #expect(try bob2.decryptSealed(after).plaintext == Data("after".utf8))
        let back = try bob2.encryptSealed(peer: aliceId, messageId: Data(repeating: 6, count: 16), plaintext: Data("back".utf8))
        #expect(try alice.decryptSealed(back).plaintext == Data("back".utf8))
        // Same identity keys throughout, so the safety number cannot change.
        #expect(try bob2.identityPublic() == bobId)
        inner.removeAll()
    }

    @Test("a refresh that arrives on an existing session is not a PreKey message")
    func refreshOnExistingSessionIsPlainRatchet() throws {
        let alice = try Session()
        let bob = try Session()
        let aliceId = try alice.identityPublic()
        let bobId = try bob.identityPublic()
        try bob.registerPeer(peerIdentity: aliceId)
        try alice.registerPeer(peerIdentity: bobId)
        try alice.initiateSession(peerIdentity: bobId, bundle: try bob.publishBundle())
        _ = try bob.decryptSealed(try alice.encryptSealed(peer: bobId, messageId: Data(repeating: 1, count: 16), plaintext: Data([1])))
        let reply = try bob.encryptSealed(peer: aliceId, messageId: Data(repeating: 2, count: 16), plaintext: Data([1]))
        _ = try alice.decryptSealed(reply)
        // Alice now has an acknowledged session; her refresh envelope is a plain ratchet message.
        let env = try alice.encryptSealed(
            peer: bobId, messageId: Data(repeating: 3, count: 16),
            plaintext: Data([RelayClient.InnerEnvelopeKind.sessionRefresh.rawValue]),
        )
        let received = try bob.decryptSealed(env)
        #expect(!received.wasPrekey)
        #expect(SessionRefreshReceiver.outcome(payload: Data(received.plaintext.dropFirst()), wasPrekey: received.wasPrekey) == .ignored)
    }

    @Test("a stranger never yields a ratchet failure")
    func strangerIsNotAnOracle() throws {
        let stranger = try Session()
        let bob = try Session()
        let bobId = try bob.identityPublic()
        try stranger.initiateSession(peerIdentity: bobId, bundle: try bob.publishBundle())
        let sealed = try stranger.encryptSealed(peer: bobId, messageId: Data(repeating: 1, count: 16), plaintext: Data([1]))
        do {
            _ = try bob.decryptSealed(sealed)
            Issue.record("must be rejected")
        } catch CryptoCoreError.ratchetFailure {
            Issue.record("a stranger must not be reported as a ratchet failure")
        } catch {
            // Rejected as an unknown sender (bad signature path).
        }
    }

    // MARK: - ChatStore: persistence and eligibility

    @MainActor
    private func freshStore() throws -> ChatStore {
        SQLiteStorage._resetForTesting()
        let path = NSTemporaryDirectory() + "pizzini-refresh-\(UUID()).sqlite"
        _ = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: Data(repeating: 0xC5, count: 32))
        return ChatStore()
    }

    @MainActor
    @Test("the limits are persisted and enforced per contact; strangers and blocked contacts are ignored")
    func storeEnforcesLimits() throws {
        let store = try freshStore()
        let a = Data(repeating: 0xA1, count: 33)
        let b = Data(repeating: 0xB2, count: 33)
        let blocked = Data(repeating: 0xC3, count: 33)
        for id in [a, b, blocked] {
            let c = Contact(identityPub: id, displayName: "C", sessionEstablished: true, addedAt: Date())
            store.state.contacts.append(c)
            Storage.upsertContact(c)
        }
        store.state.blockedIdentities.append(blocked)
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)

        // Stranger and blocked: not eligible, nothing recorded.
        store.handleRatchetFailure(peer: Data(repeating: 0xEE, count: 33))
        store.handleRatchetFailure(peer: blocked)
        #expect(store.pendingSessionRefresh.isEmpty)
        let bIdx = try #require(store.contactIndex(forIdentity: blocked))
        #expect(store.startSessionRefresh(forContactAt: bIdx, reshipChain: false, now: t0) == .notEligible)

        let aIdx = try #require(store.contactIndex(forIdentity: a))
        #expect(store.startSessionRefresh(forContactAt: aIdx, reshipChain: false, now: t0) == .started)
        // Pending: a second trigger while we wait does nothing.
        #expect(store.startSessionRefresh(forContactAt: aIdx, reshipChain: false, now: t0.addingTimeInterval(30)) == .alreadyPending)
        #expect(store.consumePendingSessionRefresh(forPeer: a, now: t0.addingTimeInterval(60)) != nil)
        // Done waiting, but ten minutes have not passed.
        #expect(store.startSessionRefresh(forContactAt: aIdx, reshipChain: false, now: t0.addingTimeInterval(120)) == .rateLimited(.tooSoon))
        #expect(store.startSessionRefresh(forContactAt: aIdx, reshipChain: false, now: t0.addingTimeInterval(700)) == .started)
        _ = store.consumePendingSessionRefresh(forPeer: a, now: t0.addingTimeInterval(710))
        #expect(store.startSessionRefresh(forContactAt: aIdx, reshipChain: false, now: t0.addingTimeInterval(1_400)) == .started)
        _ = store.consumePendingSessionRefresh(forPeer: a, now: t0.addingTimeInterval(1_410))
        // Third attempt used the day's budget.
        #expect(store.startSessionRefresh(forContactAt: aIdx, reshipChain: false, now: t0.addingTimeInterval(3_000)) == .rateLimited(.dailyLimit))

        // Another contact has its own budget.
        let otherIdx = try #require(store.contactIndex(forIdentity: b))
        #expect(store.startSessionRefresh(forContactAt: otherIdx, reshipChain: false, now: t0.addingTimeInterval(3_000)) == .started)

        // The log is in the database, so a relaunch (a fresh ChatStore over the same file) keeps the budget.
        let log = try #require(SQLiteStorage.shared).sessionRefreshLog(
            peer: a, kind: .initiated, since: t0.addingTimeInterval(-1),
        )
        #expect(log.count == 3)
    }

    @MainActor
    @Test("a pending refresh that the bundle never answered expires")
    func pendingExpires() throws {
        let store = try freshStore()
        let a = Data(repeating: 0xA1, count: 33)
        let c = Contact(identityPub: a, displayName: "C", sessionEstablished: true, addedAt: Date())
        store.state.contacts.append(c)
        Storage.upsertContact(c)
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        let idx = try #require(store.contactIndex(forIdentity: a))
        #expect(store.startSessionRefresh(forContactAt: idx, reshipChain: false, now: t0) == .started)
        #expect(store.consumePendingSessionRefresh(forPeer: a, now: t0.addingTimeInterval(SessionRefreshPolicy.bundleWaitLimit + 1)) == nil)
    }

    @MainActor
    @Test("a refresh whose bundle met the contact's cooldown is finished by a later bundle, for a day and only without a session")
    func unfinishedRefreshIsFinishedLater() throws {
        let store = try freshStore()
        let a = Data(repeating: 0xA1, count: 33)
        // After a restore every contact is without a session.
        let c = Contact(identityPub: a, displayName: "C", sessionEstablished: false, addedAt: Date())
        store.state.contacts.append(c)
        Storage.upsertContact(c)
        let idx = try #require(store.contactIndex(forIdentity: a))
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)

        // No attempt yet: an ordinary first bundle, no refresh.
        #expect(store.unfinishedSessionRefresh(forContactAt: idx, now: t0) == nil)
        // The restore's refresh starts; the contact's cooldown swallows the request and the pending window runs out.
        #expect(store.startSessionRefresh(forContactAt: idx, reshipChain: true, now: t0) == .started)
        #expect(store.consumePendingSessionRefresh(forPeer: a, now: t0.addingTimeInterval(SessionRefreshPolicy.bundleWaitLimit + 1)) == nil)
        // Seven hours later the contact's cooldown is over: its bundle finishes the refresh and ships a chain.
        let late = store.unfinishedSessionRefresh(forContactAt: idx, now: t0.addingTimeInterval(7 * 3600))
        #expect(late?.reshipChain == true)
        // After a day the attempt no longer counts.
        #expect(store.unfinishedSessionRefresh(forContactAt: idx, now: t0.addingTimeInterval(SessionRefreshPolicy.dayWindow + 1)) == nil)
        // With a session there is nothing to finish.
        store.state.contacts[idx].sessionEstablished = true
        #expect(store.unfinishedSessionRefresh(forContactAt: idx, now: t0.addingTimeInterval(7 * 3600)) == nil)
    }

    @MainActor
    @Test("an incoming refresh shows one system row, rate limited, and ignores non-PreKey envelopes")
    func incomingRow() throws {
        let store = try freshStore()
        let a = Data(repeating: 0xA1, count: 33)
        let c = Contact(identityPub: a, displayName: "C", sessionEstablished: false, addedAt: Date())
        store.state.contacts.append(c)
        Storage.upsertContact(c)
        let idx = try #require(store.contactIndex(forIdentity: a))
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)

        store.handleSessionRefreshEnvelope(payload: Data(), wasPrekey: false, contactIdx: idx, now: t0)
        #expect(store.state.contacts[idx].log.isEmpty)
        #expect(!store.state.contacts[idx].sessionEstablished)

        store.handleSessionRefreshEnvelope(payload: Data(), wasPrekey: true, contactIdx: idx, now: t0)
        #expect(store.state.contacts[idx].log.filter { $0.kind == .system }.count == 1)
        #expect(store.state.contacts[idx].sessionEstablished)
        store.handleSessionRefreshEnvelope(payload: Data(), wasPrekey: true, contactIdx: idx, now: t0.addingTimeInterval(60))
        #expect(store.state.contacts[idx].log.filter { $0.kind == .system }.count == 1)
        store.handleSessionRefreshEnvelope(payload: Data(), wasPrekey: true, contactIdx: idx, now: t0.addingTimeInterval(601))
        #expect(store.state.contacts[idx].log.filter { $0.kind == .system }.count == 2)
    }
}
