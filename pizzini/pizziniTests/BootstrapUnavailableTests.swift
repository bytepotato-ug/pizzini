import Foundation
import PizziniCryptoCore
import Testing
@testable import pizzini

/// A Keychain row that cannot be read (before the first unlock after a restart) is not a row that is gone: the start must
/// delete nothing, create nothing, wait, and open the store once the rows are readable.
@MainActor
@Suite("Bootstrap with an unreadable Keychain", .serialized)
struct BootstrapUnavailableTests {
    /// Records what the clean-up would have deleted.
    private final class Recorder {
        var calls: [String] = []
        var passcodeRows = true
        var actions: SQLiteStorage.OrphanActions {
            SQLiteStorage.OrphanActions(
                unlinkDatabase: { self.calls.append("unlink") },
                eraseKeyMaterial: { self.calls.append("eraseKey") },
                eraseAllPasscodes: { self.calls.append("eraseCodes") },
                passcodeRowsPresent: { self.passcodeRows },
            )
        }
    }

    private let path = "/tmp/pizzini-orphan-test/pizzini.sqlite"

    private func reconcile(
        _ state: DBKey.KeyMaterialState,
        fileExists: Bool,
        parentReadable: Bool = true,
        recorder: Recorder,
    ) throws {
        try SQLiteStorage.reconcileOrphans(
            path: path,
            keyState: { state },
            fileExists: { _ in fileExists },
            parentReadable: { _ in parentReadable },
            actions: recorder.actions,
        )
    }

    @Test func unreadableKeychainDeletesNothingWithTheFilePresent() throws {
        for status in [OSStatus(-25308), -25291, -25293, -26275, -34018] {
            let r = Recorder()
            #expect(throws: SQLiteStorage.BootstrapError.self) {
                try reconcile(.unavailable(status), fileExists: true, recorder: r)
            }
            #expect(r.calls.isEmpty, "status \(status): database file and passcode rows stay")
        }
    }

    @Test func unreadableKeychainDeletesNothingWithoutAFile() throws {
        let r = Recorder()
        do {
            try reconcile(.unavailable(-25308), fileExists: false, recorder: r)
            Issue.record("expected keychainUnavailable")
        } catch SQLiteStorage.BootstrapError.keychainUnavailable(let status) {
            #expect(status == -25308)
        }
        #expect(r.calls.isEmpty)
    }

    @Test func unreadableFolderIsNotAMissingFile() throws {
        // The key rows are readable and say "present"; a file that seems missing from a folder that cannot be read is unknown.
        let r = Recorder()
        #expect(throws: SQLiteStorage.BootstrapError.self) {
            try reconcile(.present, fileExists: false, parentReadable: false, recorder: r)
        }
        #expect(r.calls.isEmpty, "the key material is not erased as a ghost")
    }

    @Test func aKeychainThatFlapsBetweenLookupsStillDeletesNothing() throws {
        // First answer definite, a later one unreadable: the second decision must postpone as well.
        var answers: [DBKey.KeyMaterialState] = [.absent, .unavailable(-25308)]
        let r = Recorder()
        #expect(throws: SQLiteStorage.BootstrapError.self) {
            try SQLiteStorage.reconcileOrphans(
                path: path,
                keyState: { answers.isEmpty ? .unavailable(-25308) : answers.removeFirst() },
                fileExists: { _ in false },
                parentReadable: { _ in true },
                actions: r.actions,
            )
        }
        #expect(r.calls.isEmpty)
    }

    @Test func storageWaitsAndStaysUntouchedWhileTheKeychainIsUnreadable() {
        Storage._resetStaticsForTesting()
        SQLiteStorage._resetForTesting()
        defer { SQLiteStorage._resetForTesting() }
        var migrated = false
        let state = Storage.bootstrapIfNeeded(
            open: { throw SQLiteStorage.BootstrapError.keychainUnavailable(status: -25308) },
            migrate: { migrated = true },
        )
        #expect(state == .awaitingKeychain(-25308))
        #expect(!Storage.unrecoverableKeyMaterialFailure && !Storage.dataNewerThanApp, "not a final failure")
        #expect(!migrated)
    }

    @Test func storageOpensOnceTheKeychainIsReadable() {
        Storage._resetStaticsForTesting()
        SQLiteStorage._resetForTesting()
        defer { SQLiteStorage._resetForTesting() }
        var readable = false
        func open() throws {
            if !readable { throw SQLiteStorage.BootstrapError.keychainUnavailable(status: -25308) }
        }
        #expect(Storage.bootstrapIfNeeded(open: open, migrate: {}) == .awaitingKeychain(-25308))
        readable = true
        #expect(Storage.bootstrapIfNeeded(open: open, migrate: {}) == .ready)
        // Idempotent: a ready store is not opened again.
        var opened = false
        #expect(Storage.bootstrapIfNeeded(open: { opened = true }, migrate: {}) == .ready)
        #expect(!opened)
    }

    @Test func finalFailuresStayFinal() {
        Storage._resetStaticsForTesting()
        SQLiteStorage._resetForTesting()
        defer { SQLiteStorage._resetForTesting() }
        _ = Storage.bootstrapIfNeeded(
            open: { throw SQLiteStorage.BootstrapError.keyMaterialUnavailable(detail: "x") },
            migrate: {},
        )
        #expect(Storage.startupState == .failed(.keyMaterialUnavailable))
        var tried = false
        _ = Storage.bootstrapIfNeeded(open: { tried = true }, migrate: {})
        #expect(!tried, "a final failure is not retried")
    }

    @Test func retryRoundGivesUpAfterFiveAttemptsWithoutDeleting() async {
        Storage._resetStaticsForTesting()
        SQLiteStorage._resetForTesting()
        defer { SQLiteStorage._resetForTesting() }
        Storage.startupState = .awaitingKeychain(-25308)
        var attempts = 0
        var slept: [Duration] = []
        await Storage.runStartupRetryRound(
            protectedDataAvailable: { true },
            attempt: { attempts += 1 },
            sleep: { slept.append($0) },
        )
        #expect(attempts == 5)
        #expect(slept == Array(repeating: .seconds(1), count: 5))
        #expect(Storage.startupState == .failed(.keychainUnreadable(-25308)))
    }

    @Test func retryRoundWaitsForTheUnlockInsteadOfCountingDown() async {
        Storage._resetStaticsForTesting()
        defer { Storage._resetStaticsForTesting() }
        Storage.startupState = .awaitingKeychain(-25308)
        var attempts = 0
        await Storage.runStartupRetryRound(
            protectedDataAvailable: { false },
            attempt: { attempts += 1 },
            sleep: { _ in },
        )
        #expect(attempts == 0)
        #expect(Storage.startupState == .awaitingKeychain(-25308), "still waiting; the unlock notification is the trigger")
    }

    @Test func retryRoundStopsAsSoonAsTheStoreOpens() async {
        Storage._resetStaticsForTesting()
        defer { Storage._resetStaticsForTesting() }
        Storage.startupState = .awaitingKeychain(-25308)
        var attempts = 0
        await Storage.runStartupRetryRound(
            protectedDataAvailable: { true },
            attempt: {
                attempts += 1
                if attempts == 2 { Storage.startupState = .ready }
            },
            sleep: { _ in },
        )
        #expect(attempts == 2)
        #expect(Storage.startupState == .ready)
    }

    @Test func aGivenUpStartRecoversWhenALaterTriggerSucceeds() {
        Storage._resetStaticsForTesting()
        SQLiteStorage._resetForTesting()
        defer { SQLiteStorage._resetForTesting() }
        Storage.startupState = .failed(.keychainUnreadable(-25308))
        // Still unreadable: the message stays, no new waiting state.
        #expect(Storage.bootstrapIfNeeded(open: { throw SQLiteStorage.BootstrapError.keychainUnavailable(status: -25291) }, migrate: {}) == .failed(.keychainUnreadable(-25308)))
        #expect(Storage.bootstrapIfNeeded(open: {}, migrate: {}) == .ready)
    }

    @Test func chatStoreStaysLazyWhileWaitingAndComesUpAfterwards() {
        Storage._resetStaticsForTesting()
        SQLiteStorage._resetForTesting()
        defer { SQLiteStorage._resetForTesting() }
        Storage.startupState = .awaitingKeychain(-25308)
        let store = ChatStore()
        #expect(store.awaitingStorage)
        #expect(store.initError == nil, "waiting shows no error")
        #expect(store.session == nil)
        #expect(store.relays.isEmpty)
        // Nothing changes while the store is still not readable.
        store.resumeAfterStorageReady(bootstrap: { Storage.startupState })
        #expect(store.awaitingStorage)
        // The give-up state shows the message and keeps waiting for a later trigger.
        Storage.startupState = .failed(.keychainUnreadable(-25308))
        let given = ChatStore()
        #expect(given.awaitingStorage)
        #expect(given.initError?.contains("protected storage") == true)
        #expect(given.initError?.contains("-25308") == true)
        #expect(!given.unrecoverableStorageState)
    }

    /// The live bootstrap must go through the three-valued clean-up, never back to the boolean `isInitialized`.
    @Test func liveBootstrapUsesTheDefiniteCleanUpOnly() throws {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("pizzini/SQLiteStorage.swift")
        let source = try String(contentsOf: url, encoding: .utf8)
        #expect(source.contains("try reconcileOrphans(path: path)"))
        #expect(!source.contains("DBKey.isInitialized"))
        #expect(source.contains("try inst.attachRollbackGuard(counter: KeychainRollbackCounter())"))
    }
}
