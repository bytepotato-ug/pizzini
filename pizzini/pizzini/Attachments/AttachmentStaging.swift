import Foundation

/// The one folder for every file the app creates outside the attachment tree
/// for the duration of a single action: the original a photo or file picker
/// hands over before it is sent or discarded, and the input and output files
/// the audio and video stripper needs because AVFoundation only works on file
/// URLs.
///
/// These files can hold the unstripped original (location included), so they
/// must not outlive the action. iOS does not clear the temporary directory on
/// demand, so the lifetime is enforced here: callers delete a file when the
/// draft is sent or discarded, `purge` removes whatever is left at launch
/// (an abort or crash between pick and send), and the wipe calls it too.
/// Everything lives under one root instead of behind name prefixes, so a
/// future file kind cannot be forgotten by the cleanup.
///
/// Layout: `<tmp>/pizzini-attach/<prefix>-<uuid>/<filename>`. The per-file
/// directory lets `remove` delete a file together with anything a framework
/// placed next to it, and keeps a hostile filename from naming another entry.
enum AttachmentStaging {
    static let rootName = "pizzini-attach"

    /// The staging root. Nothing here is created until `makeURL` is called.
    nonisolated static var root: URL {
        URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent(rootName, isDirectory: true)
    }

    /// A fresh, not yet existing file URL inside its own directory under the
    /// root. The root and the directory are created with the strongest file
    /// protection class (the original is only written and read while the app
    /// is in the foreground, so `complete` costs nothing) and the root is
    /// excluded from backups. `filename` is reduced to its last path
    /// component through the sanitizer so it cannot leave the directory.
    nonisolated static func makeURL(prefix: String, filename: String) throws -> URL {
        let fm = FileManager.default
        let attrs: [FileAttributeKey: Any] = [.protectionKey: FileProtectionType.complete]
        var rootURL = root
        try fm.createDirectory(at: rootURL, withIntermediateDirectories: true, attributes: attrs)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? rootURL.setResourceValues(values)
        let dir = rootURL.appendingPathComponent("\(prefix)-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: dir, withIntermediateDirectories: false, attributes: attrs)
        return dir.appendingPathComponent(FilenameSanitizer.sanitize(filename), isDirectory: false)
    }

    /// Protects a file the caller just created in the staging area (a copy
    /// made by `FileManager`, which does not apply the class on its own).
    nonisolated static func protect(_ url: URL) {
        try? FileManager.default.setAttributes([.protectionKey: FileProtectionType.complete], ofItemAtPath: url.path)
    }

    /// Deletes a staged file together with its directory. A URL outside the
    /// staging root is treated as a plain file and removed alone, so a caller
    /// never loses the cleanup when it was handed some other URL.
    nonisolated static func remove(_ url: URL) {
        let dir = url.deletingLastPathComponent()
        if dir.deletingLastPathComponent().standardizedFileURL.path == root.standardizedFileURL.path {
            try? FileManager.default.removeItem(at: dir)
        } else {
            try? FileManager.default.removeItem(at: url)
        }
    }

    /// Deletes everything under the root, except the directories that hold
    /// the files in `keeping` (a draft that is still open). Launch and the
    /// wipe call it without exceptions and remove the root itself.
    nonisolated static func purge(keeping: [URL] = []) {
        let fm = FileManager.default
        if keeping.isEmpty {
            try? fm.removeItem(at: root)
            return
        }
        let kept = Set(keeping.map { $0.deletingLastPathComponent().standardizedFileURL.path })
        let children = (try? fm.contentsOfDirectory(at: root, includingPropertiesForKeys: nil)) ?? []
        for child in children where !kept.contains(child.standardizedFileURL.path) {
            try? fm.removeItem(at: child)
        }
    }
}
