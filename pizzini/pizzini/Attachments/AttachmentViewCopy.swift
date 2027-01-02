import CryptoKit
import Foundation

/// The short lived plaintext copy that Preview and Save to Files need.
///
/// QuickLook, the share menu and the Mac save panel all want a file URL, and
/// the stored attachment is sealed (`SealedFile`), so a tap opens the file
/// and writes the plaintext to the staging folder (`AttachmentStaging`),
/// complete file protection, never earlier than the tap. The caller deletes
/// the copy when the sheet or menu closes; copies that outlive that anyway
/// (an "Open in" target that copies later, a crash) are swept by age on the
/// next tap, and the launch and the wipe remove everything in the staging
/// folder.
///
/// While the viewer is open the plaintext is on disk: that is the documented
/// remainder, and what the system keeps on its own (thumbnails, recents) is
/// outside the app's reach.
nonisolated enum AttachmentViewCopy {
    /// Staging prefix of these copies, so the age sweep leaves other kinds
    /// of staged files (an open draft) alone.
    static let stagingPrefix = "view"
    /// Copies older than this are removed by the next `make`.
    static let maxAge: TimeInterval = 10 * 60

    /// Opens the sealed file at `source` and writes its plaintext to a fresh
    /// staging directory under the file's own name. Throws when the file is
    /// gone, not sealed, or does not open; there is no fallback to the
    /// stored file.
    static func make(from source: URL, root: URL, key: SymmetricKey, now: Date = Date()) throws -> URL {
        removeExpired(now: now)
        let plain = try SealedFile.read(url: source, root: root, key: key)
        let url = try AttachmentStaging.makeURL(prefix: stagingPrefix, filename: source.lastPathComponent)
        do {
            try plain.write(to: url, options: [.atomic, .completeFileProtection])
        } catch {
            AttachmentStaging.remove(url)
            throw error
        }
        return url
    }

    /// `make` with the app's sandbox and vault.
    static func make(from source: URL) throws -> URL {
        try make(from: source, root: AttachmentSandbox.root(), key: AttachmentVault.shared.key())
    }

    /// `make` off the calling actor: opening and writing up to 64 MiB should
    /// not stall a tap. `nil` when the copy could not be made.
    static func makeInBackground(from source: URL?) async -> URL? {
        guard let source else { return nil }
        return await Task.detached(priority: .userInitiated) { try? make(from: source) }.value
    }

    /// Deletes the view copies in the staging folder that are older than
    /// `maxAge`.
    static func removeExpired(now: Date = Date(), maxAge: TimeInterval = AttachmentViewCopy.maxAge) {
        let fm = FileManager.default
        let keys: [URLResourceKey] = [.creationDateKey, .contentModificationDateKey]
        let children = (try? fm.contentsOfDirectory(at: AttachmentStaging.root, includingPropertiesForKeys: keys)) ?? []
        for child in children where child.lastPathComponent.hasPrefix(stagingPrefix + "-") {
            let values = try? child.resourceValues(forKeys: Set(keys))
            let born = values?.creationDate ?? values?.contentModificationDate ?? .distantPast
            if now.timeIntervalSince(born) > maxAge {
                try? fm.removeItem(at: child)
            }
        }
    }
}
