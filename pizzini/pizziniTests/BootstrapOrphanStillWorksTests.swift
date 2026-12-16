import Foundation
import Testing
@testable import pizzini

/// The clean-up of an interrupted wipe must keep working when the Keychain gives a definite answer: only an unreadable
/// Keychain postpones it.
@MainActor
@Suite("Bootstrap orphan clean-up with definite answers")
struct BootstrapOrphanStillWorksTests {
    private final class Recorder {
        var calls: [String] = []
        var passcodeRows = false
        var actions: SQLiteStorage.OrphanActions {
            SQLiteStorage.OrphanActions(
                unlinkDatabase: { self.calls.append("unlink") },
                eraseKeyMaterial: { self.calls.append("eraseKey") },
                eraseAllPasscodes: { self.calls.append("eraseCodes") },
                passcodeRowsPresent: { self.passcodeRows },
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

    @Test func orphanOneRemovesTheDatabaseAndTheCodesWhenTheKeyIsDefinitelyAbsent() throws {
        let r = Recorder()
        try reconcile(.absent, fileExists: true, r)
        #expect(r.calls == ["unlink", "eraseCodes"])
    }

    @Test func orphanTwoRemovesGhostKeyMaterialWhenThereIsNoFile() throws {
        let r = Recorder()
        try reconcile(.present, fileExists: false, r)
        #expect(r.calls == ["eraseKey", "eraseCodes"])
    }

    @Test func reconciliationThreeDropsLeftoverCodes() throws {
        let r = Recorder()
        r.passcodeRows = true
        try reconcile(.absent, fileExists: false, r)
        #expect(r.calls == ["eraseCodes"])
    }

    @Test func aCleanStateAndAnOrdinaryRelaunchChangeNothing() throws {
        let fresh = Recorder()
        try reconcile(.absent, fileExists: false, fresh)
        #expect(fresh.calls.isEmpty)
        let relaunch = Recorder()
        relaunch.passcodeRows = true
        try reconcile(.present, fileExists: true, relaunch)
        #expect(relaunch.calls.isEmpty)
    }
}
