import Foundation
import PizziniTor
import Testing
@testable import pizzini

/// The duress wipe must leave no trace of the Tor/Arti client or of the cached
/// transparency log in the container. The real wipe (`Storage.eraseAndReinitialize`)
/// erases the Keychain and the database of the host it runs on and never runs in
/// a test; these tests drive the same erasers on a throwaway container and pin
/// the wiring by reading the source.
@Suite("Duress wipe: container inventory")
struct DuressWipeContainerInventoryTests {
    private struct Container {
        let root: URL
        var appSupport: URL { root.appendingPathComponent("Library/Application Support", isDirectory: true) }
        var caches: URL { root.appendingPathComponent("Library/Caches", isDirectory: true) }
        /// Short on purpose: the Arti socket path has to fit in 103 bytes.
        var tmp: String { root.path + "/t" }
    }

    private func makeContainer() throws -> Container {
        #if os(macOS)
        // The Mac app is sandboxed: /tmp is out of reach, and its own temporary directory is short enough.
        let base = NSTemporaryDirectory()
        #else
        let base = "/tmp"
        #endif
        let root = URL(fileURLWithPath: base, isDirectory: true)
            .appendingPathComponent("pzw-\(UUID().uuidString.prefix(8))", isDirectory: true)
        let c = Container(root: root)
        let fm = FileManager.default
        try fm.createDirectory(at: c.appSupport, withIntermediateDirectories: true)
        try fm.createDirectory(at: c.caches, withIntermediateDirectories: true)
        try fm.createDirectory(atPath: c.tmp, withIntermediateDirectories: true)
        return c
    }

    private func write(_ url: URL, _ text: String = "x") throws {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(text.utf8).write(to: url)
    }

    private func names(_ dir: URL) -> [String] {
        ((try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? []).sorted()
    }

    /// What a device that ran Tor, Arti and the log fetch leaves behind.
    private func populate(_ c: Container) throws {
        try write(c.appSupport.appendingPathComponent("tor/state"), "Guard in=default")
        try write(c.appSupport.appendingPathComponent("tor/cached-microdesc-consensus"))
        try write(c.appSupport.appendingPathComponent("arti/state/guards.json"))
        try write(c.appSupport.appendingPathComponent("arti/cache/dir.sqlite3"))
        try write(c.caches.appendingPathComponent("tor/legacy-state"))
        try write(c.caches.appendingPathComponent("pizzini-transparency-log.ndjson"))
        try write(c.caches.appendingPathComponent("pizzini-transparency-log-watermark"))
        let socket = try #require(ArtiSocketPath.choose(temporaryDirectory: c.tmp))
        try write(URL(fileURLWithPath: socket))
    }

    @Test("Tor, Arti, the socket directory and the transparency cache are gone after the wipe erasers")
    func nothingStaysBehind() throws {
        let c = try makeContainer()
        defer { try? FileManager.default.removeItem(at: c.root) }
        let socket = try #require(ArtiSocketPath.choose(temporaryDirectory: c.tmp))
        defer { try? FileManager.default.removeItem(at: URL(fileURLWithPath: socket).deletingLastPathComponent()) }
        try populate(c)
        // Not ours to delete: an unrelated file next to the state.
        try write(c.appSupport.appendingPathComponent("unrelated.txt"))
        try write(c.caches.appendingPathComponent("unrelated-cache"))

        let tor = TorController.removeOnDiskState(applicationSupport: c.appSupport, caches: c.caches, temporaryDirectory: c.tmp)
        let cache = TransparencyLog.eraseCache(cachesDirectory: c.caches)

        #expect(tor)
        #expect(cache)
        #expect(names(c.appSupport) == ["unrelated.txt"])
        #expect(names(c.caches) == ["unrelated-cache"])
        #expect(!FileManager.default.fileExists(atPath: URL(fileURLWithPath: socket).deletingLastPathComponent().path))
    }

    @Test("A container that never ran Tor is clean without an error")
    func missingStateIsNotAnError() throws {
        let c = try makeContainer()
        defer { try? FileManager.default.removeItem(at: c.root) }
        #expect(TorController.removeOnDiskState(applicationSupport: c.appSupport, caches: c.caches, temporaryDirectory: c.tmp))
        #expect(TransparencyLog.eraseCache(cachesDirectory: c.caches))
    }

    @Test("A second run finds nothing and still reports clean")
    func idempotent() throws {
        let c = try makeContainer()
        defer { try? FileManager.default.removeItem(at: c.root) }
        let socket = try #require(ArtiSocketPath.choose(temporaryDirectory: c.tmp))
        defer { try? FileManager.default.removeItem(at: URL(fileURLWithPath: socket).deletingLastPathComponent()) }
        try populate(c)
        #expect(TorController.removeOnDiskState(applicationSupport: c.appSupport, caches: c.caches, temporaryDirectory: c.tmp))
        #expect(TorController.removeOnDiskState(applicationSupport: c.appSupport, caches: c.caches, temporaryDirectory: c.tmp))
    }

    @Test("Both state locations of the two Tor transports are listed")
    func locationsCoverBothTransports() throws {
        let c = try makeContainer()
        defer { try? FileManager.default.removeItem(at: c.root) }
        let paths = TorController.onDiskStateLocations(applicationSupport: c.appSupport, caches: c.caches, temporaryDirectory: c.tmp).map(\.path)
        #expect(paths.contains(c.appSupport.appendingPathComponent("tor").path))
        #expect(paths.contains(c.appSupport.appendingPathComponent("arti").path))
        #expect(paths.contains(c.caches.appendingPathComponent("tor").path))
        #expect(paths.count == 4)
    }

    @Test("The cache eraser reports a file it cannot remove")
    func unremovableCacheIsReported() throws {
        let c = try makeContainer()
        defer {
            try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: c.caches.path)
            try? FileManager.default.removeItem(at: c.root)
        }
        try write(c.caches.appendingPathComponent("pizzini-transparency-log.ndjson"))
        // A read-only parent directory makes the unlink fail.
        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: c.caches.path)
        #expect(!TransparencyLog.eraseCache(cachesDirectory: c.caches))
    }

    @MainActor
    @Test("One failing eraser does not skip the other and makes the result false")
    func combinationRunsBoth() {
        var torRan = false
        var cacheRan = false
        let failTor = WipeInventory.eraseNetworkState(tor: { torRan = true; return false }, transparencyCache: { cacheRan = true; return true })
        #expect(failTor == false)
        #expect(torRan && cacheRan)
        torRan = false; cacheRan = false
        let failCache = WipeInventory.eraseNetworkState(tor: { torRan = true; return true }, transparencyCache: { cacheRan = true; return false })
        #expect(failCache == false)
        #expect(torRan && cacheRan)
        #expect(WipeInventory.eraseNetworkState(tor: { true }, transparencyCache: { true }))
    }

    @Test("An unconfirmed network state makes the wipe incomplete")
    func networkStateCountsInTheResult() {
        #expect(Storage.wipeConfirmed(keyMaterial: true, backupKey: true, networkState: true))
        #expect(!Storage.wipeConfirmed(keyMaterial: true, backupKey: true, networkState: false))
    }

    @Test("The duress path calls the network-state eraser before the database is unlinked")
    func wipeIsWired() throws {
        let storage = try String(contentsOfFile: sourcePath("Storage.swift"), encoding: .utf8)
        let call = try #require(storage.range(of: "WipeInventory.eraseNetworkState()"))
        let unlink = try #require(storage.range(of: "SQLiteStorage.unlinkDatabaseFiles()"))
        let keys = try #require(storage.range(of: "var keyMaterialErased = DBKey.eraseKeyMaterial()"))
        #expect(keys.lowerBound < call.lowerBound)
        #expect(call.lowerBound < unlink.lowerBound)
        // Only on the duress path: the plain reset keeps the network posture.
        let before = String(storage[..<call.lowerBound])
        let guardRange = try #require(before.range(of: "if clearPasscodes {", options: .backwards))
        #expect(before.distance(from: guardRange.lowerBound, to: before.endIndex) < 700)
    }

    @Test("Both Tor transports implement the synchronous wipe eraser")
    func transportsImplementEraser() throws {
        let dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("swift/Sources/PizziniTor")
        let arti = try String(contentsOf: dir.appendingPathComponent("TorControllerArti.swift"), encoding: .utf8)
        let ctor = try String(contentsOf: dir.appendingPathComponent("TorControllerCTor.swift"), encoding: .utf8)
        #expect(arti.contains("public func eraseOnDiskStateForWipe() -> Bool"))
        #expect(ctor.contains("public func eraseOnDiskStateForWipe() -> Bool"))
        // Arti must be stopped synchronously (the detached stop returns before the state is released).
        let body = try #require(arti.range(of: "public func eraseOnDiskStateForWipe() -> Bool"))
        #expect(arti[body.upperBound...].prefix(600).contains("ArtiBridge.stopAndWait()"))
    }

    private func sourcePath(_ name: String) -> String {
        URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("pizzini/\(name)").path
    }
}
