import Foundation
import Testing
@testable import pizzini

/// The attachment tree exists only while the database file and the key
/// material both do: an interrupted wipe must not leave files behind.
@MainActor
@Suite("Orphan clean-up covers the attachment tree")
struct OrphanAttachmentSweepTests {
    private final class Recorder {
        var calls: [String] = []
        var actions: SQLiteStorage.OrphanActions {
            SQLiteStorage.OrphanActions(
                unlinkDatabase: { self.calls.append("unlink") },
                eraseKeyMaterial: { self.calls.append("eraseKey") },
                eraseAllPasscodes: { self.calls.append("eraseCodes") },
                passcodeRowsPresent: { false },
                eraseAttachments: { self.calls.append("attachments") },
            )
        }
    }

    private func reconcile(_ state: DBKey.KeyMaterialState, fileExists: Bool, parentReadable: Bool = true, _ r: Recorder) throws {
        try SQLiteStorage.reconcileOrphans(
            path: "/tmp/pizzini-orphan-test/pizzini.sqlite",
            keyState: { state },
            fileExists: { _ in fileExists },
            parentReadable: { _ in parentReadable },
            actions: r.actions,
        )
    }

    @Test func databaseWithoutKeyMaterialRemovesTheAttachmentsToo() throws {
        let r = Recorder()
        try reconcile(.absent, fileExists: true, r)
        #expect(r.calls.contains("attachments") && r.calls.contains("unlink"))
    }

    @Test func keyMaterialWithoutDatabaseRemovesTheAttachmentsToo() throws {
        let r = Recorder()
        try reconcile(.present, fileExists: false, r)
        #expect(r.calls.contains("attachments") && r.calls.contains("eraseKey"))
    }

    @Test func neitherDatabaseNorKeyMaterialRemovesLeftoverAttachments() throws {
        let r = Recorder()
        try reconcile(.absent, fileExists: false, r)
        #expect(r.calls == ["attachments"])
    }

    @Test func anOrdinaryRelaunchKeepsTheAttachments() throws {
        let r = Recorder()
        try reconcile(.present, fileExists: true, r)
        #expect(r.calls.isEmpty)
    }

    @Test func anUnreadableKeychainOrFolderDeletesNothing() {
        let locked = Recorder()
        #expect(throws: SQLiteStorage.BootstrapError.self) {
            try reconcile(.unavailable(errSecInteractionNotAllowed), fileExists: true, locked)
        }
        #expect(locked.calls.isEmpty)
        let folder = Recorder()
        #expect(throws: SQLiteStorage.BootstrapError.self) {
            try reconcile(.absent, fileExists: false, parentReadable: false, folder)
        }
        #expect(folder.calls.isEmpty)
    }

    @Test func theLiveActionRemovesTheTreeAndTheStagingFolder() throws {
        // The live closure touches the app's real folders, so it is read, not run.
        let source = try String(contentsOfFile: Self.sourceDirectory + "/SQLiteStorage+Orphans.swift", encoding: .utf8)
        let live = try #require(source.range(of: "eraseAttachments: {"))
        let body = String(source[live.upperBound...].prefix(120))
        #expect(body.contains("AttachmentSandbox.eraseEverything()"))
        #expect(body.contains("AttachmentStaging.purge()"))
    }

    @Test func theMigrationRunsInBootstrapOnlyForAnOpenStore() throws {
        let source = try String(contentsOfFile: Self.sourceDirectory + "/Storage.swift", encoding: .utf8)
        #expect(source.contains("if SQLiteStorage.shared != nil { AttachmentSandbox.migrateToSealed() }"))
    }

    private static var sourceDirectory: String {
        ((#filePath as NSString).deletingLastPathComponent as NSString).deletingLastPathComponent + "/pizzini"
    }
}
