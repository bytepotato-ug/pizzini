import Foundation
import Testing
@testable import pizzini

/// The folder for the originals of picked files and the stripper's
/// intermediate files: every path lies under one root, removal takes the
/// whole per-file directory, and launch and the wipe leave nothing behind.
/// The tests share the real staging root, so they run serialized.
@Suite("Attachment staging", .serialized)
struct AttachmentStagingTests {
    private let fm = FileManager.default

    private func tmpEntries() -> [String] {
        (try? fm.contentsOfDirectory(atPath: NSTemporaryDirectory())) ?? []
    }

    @Test("makeURL puts the file under the staging root, in its own directory")
    func pathIsInsideRoot() throws {
        defer { AttachmentStaging.purge() }
        let url = try AttachmentStaging.makeURL(prefix: "pick", filename: "IMG_1.heic")
        let rootPath = AttachmentStaging.root.standardizedFileURL.path
        #expect(url.deletingLastPathComponent().deletingLastPathComponent().standardizedFileURL.path == rootPath)
        #expect(url.deletingLastPathComponent().lastPathComponent.hasPrefix("pick-"))
        #expect(url.lastPathComponent == "IMG_1.heic")
        // The directory exists so the caller can write straight away.
        try Data([1]).write(to: url)
        #expect(fm.fileExists(atPath: url.path))
        let values = try AttachmentStaging.root.resourceValues(forKeys: [.isExcludedFromBackupKey])
        #expect(values.isExcludedFromBackup == true)
    }

    @Test("a hostile file name cannot leave its directory")
    func hostileNameStaysInside() throws {
        defer { AttachmentStaging.purge() }
        let url = try AttachmentStaging.makeURL(prefix: "doc", filename: "../../../evil.txt")
        let rootPath = AttachmentStaging.root.standardizedFileURL.path
        #expect(url.deletingLastPathComponent().deletingLastPathComponent().standardizedFileURL.path == rootPath)
        #expect(!url.lastPathComponent.contains("/"))
    }

    @Test("remove deletes the file and its directory, nothing else")
    func removeTakesTheDirectory() throws {
        defer { AttachmentStaging.purge() }
        let a = try AttachmentStaging.makeURL(prefix: "pick", filename: "a.jpg")
        let b = try AttachmentStaging.makeURL(prefix: "pick", filename: "b.jpg")
        try Data([1]).write(to: a)
        try Data([2]).write(to: b)
        AttachmentStaging.remove(a)
        #expect(!fm.fileExists(atPath: a.deletingLastPathComponent().path))
        #expect(fm.fileExists(atPath: b.path))
    }

    @Test("remove of a URL outside the staging root removes just that file")
    func removeOutsideRoot() throws {
        let dir = fm.temporaryDirectory.appendingPathComponent("stg-test-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: dir) }
        let f = dir.appendingPathComponent("x.bin")
        let sibling = dir.appendingPathComponent("y.bin")
        try Data([1]).write(to: f)
        try Data([2]).write(to: sibling)
        AttachmentStaging.remove(f)
        #expect(!fm.fileExists(atPath: f.path))
        #expect(fm.fileExists(atPath: sibling.path))
    }

    @Test("purge removes everything and the root itself")
    func purgeRemovesAll() throws {
        for prefix in ["pick", "doc", "av-in", "view"] {
            let u = try AttachmentStaging.makeURL(prefix: prefix, filename: "f.bin")
            try Data([9]).write(to: u)
        }
        AttachmentStaging.purge()
        #expect(!fm.fileExists(atPath: AttachmentStaging.root.path))
    }

    @Test("purge keeps the directory of a draft that is still open")
    func purgeKeepsOpenDraft() throws {
        defer { AttachmentStaging.purge() }
        let open = try AttachmentStaging.makeURL(prefix: "pick", filename: "open.jpg")
        let stale = try AttachmentStaging.makeURL(prefix: "pick", filename: "stale.jpg")
        try Data([1]).write(to: open)
        try Data([2]).write(to: stale)
        AttachmentStaging.purge(keeping: [open])
        #expect(fm.fileExists(atPath: open.path))
        #expect(!fm.fileExists(atPath: stale.deletingLastPathComponent().path))
    }

    @Test("the audio and video stripper leaves no plain temporary file behind")
    func noPlainTemporaryFileOutsideStagingAfterStrip() {
        AttachmentStaging.purge()
        // The export fails on bytes that are not a movie; the cleanup must
        // run on the failure path as well.
        _ = try? MetadataStripper.stripped(Data(repeating: 7, count: 64), filename: "a.mp4", mimeType: "video/mp4")
        let leftovers = tmpEntries().filter { $0.hasPrefix("av-in-") || $0.hasPrefix("av-out-") }
        #expect(leftovers.isEmpty)
        let staged = (try? fm.contentsOfDirectory(atPath: AttachmentStaging.root.path)) ?? []
        #expect(staged.isEmpty)
    }

    /// Running the real wipe in a test would erase the simulator's keychain
    /// and database, so the wiring is checked in the source instead: the wipe
    /// and both launch paths must call the purge.
    @Test("the wipe and both launch paths purge the staging folder")
    func wipeAndLaunchPurge() throws {
        let app = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("pizzini", isDirectory: true)
        let storage = try String(contentsOf: app.appendingPathComponent("Storage.swift"), encoding: .utf8)
        let start = try #require(storage.range(of: "static func eraseAndReinitialize("))
        let body = storage[start.lowerBound...]
        let call = try #require(body.range(of: "AttachmentStaging.purge()"))
        // The purge runs before the database file is unlinked (step 4).
        let unlink = try #require(body.range(of: "SQLiteStorage.unlinkDatabaseFiles()"))
        #expect(call.lowerBound < unlink.lowerBound)

        let push = try String(contentsOf: app.appendingPathComponent("PushNotifications.swift"), encoding: .utf8)
        #expect(push.components(separatedBy: "AttachmentStaging.purge()").count - 1 == 2)
    }
}
