import Foundation
import Testing
@testable import pizzini

/// The failed-attempt counter lives in the Keychain and outlives a reinstall like the code rows do. Every clean-up
/// that drops leftover code rows must drop it too, or the next code the user sets starts throttled.
@MainActor
@Suite("Lockout counter and orphan clean-up")
struct LockoutCounterOrphanTests {
    private final class Recorder {
        var calls: [String] = []
        var passcodeRows = false
        var actions: SQLiteStorage.OrphanActions {
            SQLiteStorage.OrphanActions(
                unlinkDatabase: { self.calls.append("unlink") },
                eraseKeyMaterial: { self.calls.append("eraseKey") },
                eraseAllPasscodes: { self.calls.append("eraseCodes") },
                passcodeRowsPresent: { self.passcodeRows },
                resetLockoutCounter: { self.calls.append("resetCounter") },
            )
        }
    }

    private func reconcile(_ state: DBKey.KeyMaterialState, fileExists: Bool, _ r: Recorder) throws {
        try SQLiteStorage.reconcileOrphans(
            path: "/tmp/pizzini-orphan-test/pizzini.sqlite",
            keyState: { state },
            fileExists: { _ in fileExists },
            parentReadable: { _ in true },
            actions: r.actions,
        )
    }

    @Test func databaseWithoutKeyDropsTheCounter() throws {
        let r = Recorder()
        try reconcile(.absent, fileExists: true, r)
        #expect(r.calls == ["unlink", "eraseCodes", "resetCounter"])
    }

    @Test func ghostKeyMaterialDropsTheCounter() throws {
        let r = Recorder()
        try reconcile(.present, fileExists: false, r)
        #expect(r.calls == ["eraseKey", "eraseCodes", "resetCounter"])
    }

    @Test func leftoverCodeRowsDropTheCounter() throws {
        let r = Recorder()
        r.passcodeRows = true
        try reconcile(.absent, fileExists: false, r)
        #expect(r.calls == ["eraseCodes", "resetCounter"])
    }

    @Test func anOrdinaryRelaunchKeepsTheCounter() throws {
        let r = Recorder()
        r.passcodeRows = true
        try reconcile(.present, fileExists: true, r)
        #expect(r.calls.isEmpty)
    }

    @Test("the live clean-up wires the counter reset to the Keychain row")
    func liveActionResetsTheCounter() throws {
        // The live action touches the real Keychain, so the wiring is checked in the source.
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        let source = try String(contentsOf: root.appendingPathComponent("pizzini/SQLiteStorage+Orphans.swift"), encoding: .utf8)
        #expect(source.contains("resetLockoutCounter: { PasscodeLockoutStore.reset() }"))
        let passcodes = try String(contentsOf: root.appendingPathComponent("pizzini/AppPasscode.swift"), encoding: .utf8)
        // A code set where none was set starts a new counter.
        #expect(passcodes.contains("if wasUnset { PasscodeLockoutStore.reset() }"))
    }
}
