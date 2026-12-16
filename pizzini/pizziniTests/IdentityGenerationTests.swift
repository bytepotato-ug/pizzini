import Foundation
import Testing
@testable import pizzini

/// Delayed work of one identity must not run for the next one.
@MainActor
@Suite("Identity generation")
struct IdentityGenerationTests {
    private func freshStore() throws -> ChatStore {
        SQLiteStorage._resetForTesting()
        let path = NSTemporaryDirectory() + "pizzini-idgen-\(UUID()).sqlite"
        _ = try SQLiteStorage._bootstrapForTesting(path: path, rawKey: Data(repeating: 0xC8, count: 32))
        return ChatStore()
    }

    /// The main actor can be held by other suites for a minute or more when the whole suite runs (the
    /// passcode tests derive keys in a debug build), so a positive wait polls with a generous budget.
    /// The budget counts only the time this loop was actually scheduled: a stall of the main actor is
    /// not time the work under test was given, and a wall clock deadline would expire during it.
    private func waitUntil(_ condition: () -> Bool) async throws {
        var budget: TimeInterval = 60
        var last = Date()
        while !condition(), budget > 0 {
            try await Task.sleep(nanoseconds: 20_000_000)
            let now = Date()
            budget -= min(now.timeIntervalSince(last), 0.5)
            last = now
        }
    }

    @Test("Work with no identity change in between runs")
    func runsNormally() async throws {
        let store = try freshStore()
        var ran = false
        store.runIdentityBound(afterSeconds: 0.05) { _ in ran = true }
        try await waitUntil { ran && store.identityBoundTasks.isEmpty }
        #expect(ran)
        #expect(store.identityBoundTasks.isEmpty)
    }

    @Test("A wipe or reset during the sleep stops the work")
    func invalidationStopsPendingWork() async throws {
        let store = try freshStore()
        var ran = false
        store.runIdentityBound(afterSeconds: 0.1) { _ in ran = true }
        #expect(store.identityBoundTasks.count == 1)
        let before = store.identityGeneration
        store.invalidateIdentityBoundWork()
        #expect(store.identityGeneration == before &+ 1)
        #expect(store.identityBoundTasks.isEmpty)
        try await Task.sleep(nanoseconds: 400_000_000)
        #expect(!ran)
    }

    @Test("The generation check alone stops work whose task was not cancelled")
    func generationGuardWithoutCancel() async throws {
        let store = try freshStore()
        var ran = false
        store.runIdentityBound(afterSeconds: 0.1) { _ in ran = true }
        store.identityGeneration &+= 1
        // The task ends (and leaves the set) only after it looked at the generation.
        try await waitUntil { store.identityBoundTasks.isEmpty }
        #expect(store.identityBoundTasks.isEmpty)
        #expect(!ran)
    }

    @Test("Work started after the change is not affected")
    func laterWorkRuns() async throws {
        let store = try freshStore()
        store.invalidateIdentityBoundWork()
        var ran = false
        store.runIdentityBound(afterSeconds: 0.05) { _ in ran = true }
        try await waitUntil { ran }
        #expect(ran)
    }

    @Test("Invalidation frees the post-import flag so a later import can start")
    func postImportFlagIsReset() throws {
        let store = try freshStore()
        store.postImportRunning = true
        store.invalidateIdentityBoundWork()
        #expect(!store.postImportRunning)
    }

    @Test("Every path that replaces the identity invalidates first; the delayed sends use the bound runner")
    func wiring() throws {
        let dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("pizzini")
        let store = try String(contentsOf: dir.appendingPathComponent("ChatStore.swift"), encoding: .utf8)
        for signature in ["func duressWipe() {", "func resetIdentity() {", "func adoptImportedSnapshot(kind: SnapshotKind) {"] {
            let r = try #require(store.range(of: signature))
            #expect(store[r.upperBound...].prefix(80).contains("invalidateIdentityBoundWork()"), "\(signature)")
        }
        #expect(store.contains("runIdentityBound(afterSeconds: seconds)"))
        let groups = try String(contentsOf: dir.appendingPathComponent("ChatStoreGroups.swift"), encoding: .utf8)
        #expect(groups.contains("runIdentityBound(afterSeconds: delay)"))
        #expect(!groups.contains("Task { [weak self] in\n                try? await Task.sleep(nanoseconds: UInt64(delay"))
    }
}
