import CryptoKit
import Foundation
import os

private let sealingLog = Logger(subsystem: "app.pizzini", category: "attachment-sealing")

extension AttachmentSandbox {
    /// Marker inside `attachments/`: every file that existed when it was
    /// written is sealed. The wipe removes the whole tree and the marker with it.
    nonisolated static let sealedMarkerName = ".sealed-v1"

    /// Start-up pass over the attachment tree, run once the store is open and
    /// before any attachment is read.
    ///
    /// 1. Every start: delete the partial pieces `incoming/*/chunk-*.bin`. The
    ///    receiver's list of transfers in progress is memory only, so after a
    ///    restart nothing can finish them, and a crash would otherwise leave
    ///    them lying around until the seven day cleanup.
    /// 2. Until the marker exists: seal every file of an earlier build that is
    ///    still plaintext, in place (the write is atomic and binds the file
    ///    to its final path). The marker is written only when all of them
    ///    were sealed, so an interrupted pass (disk full, key not readable) is
    ///    repeated at the next start. Until then such a file is simply
    ///    unavailable in the app, because reading demands the seal.
    ///
    /// Returns whether the marker is in place afterwards.
    @discardableResult
    nonisolated static func migrateToSealed(root: URL, key: () throws -> SymmetricKey) -> Bool {
        let fm = FileManager.default
        removePartialChunks(root: root)
        let marker = root.appendingPathComponent(sealedMarkerName, isDirectory: false)
        if fm.fileExists(atPath: marker.path) { return true }
        var complete = true
        for parent in [inboundName, outboundName] {
            let parentURL = root.appendingPathComponent(parent, isDirectory: true)
            for dir in subdirectories(of: parentURL) {
                for file in regularFiles(in: dir) where !SealedFile.isSealed(file) {
                    do {
                        let plain = try Data(contentsOf: file)
                        if plain.count > SealedFile.maxPlainBytes {
                            // Cannot be sealed and never was a valid attachment:
                            // plaintext must not stay behind, so it goes.
                            try fm.removeItem(at: file)
                            continue
                        }
                        try SealedFile.write(plain, to: file, root: root, key: try key())
                    } catch {
                        sealingLog.error("sealing a stored attachment failed: \(String(describing: error), privacy: .private)")
                        complete = false
                    }
                }
            }
        }
        guard complete else { return false }
        do {
            try Data().write(to: marker, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            return true
        } catch {
            return false
        }
    }

    /// The app's own tree and key.
    @discardableResult
    nonisolated static func migrateToSealed() -> Bool {
        guard let root = try? root() else { return false }
        return migrateToSealed(root: root, key: { try AttachmentVault.shared.key() })
    }

    private nonisolated static func removePartialChunks(root: URL) {
        let fm = FileManager.default
        let parentURL = root.appendingPathComponent(inboundName, isDirectory: true)
        for dir in subdirectories(of: parentURL) {
            for file in regularFiles(in: dir) {
                let name = file.lastPathComponent
                if name.hasPrefix("chunk-"), name.hasSuffix(".bin") { try? fm.removeItem(at: file) }
            }
            if let rest = try? fm.contentsOfDirectory(atPath: dir.path), rest.isEmpty {
                try? fm.removeItem(at: dir)
            }
        }
    }

    private nonisolated static func subdirectories(of url: URL) -> [URL] {
        entries(of: url).filter { $0.type == .typeDirectory }.map(\.url)
    }

    /// Regular files only: a symbolic link is never followed.
    private nonisolated static func regularFiles(in url: URL) -> [URL] {
        entries(of: url).filter { $0.type == .typeRegular }.map(\.url)
    }

    private nonisolated static func entries(of url: URL) -> [(url: URL, type: FileAttributeType?)] {
        let fm = FileManager.default
        guard let names = try? fm.contentsOfDirectory(atPath: url.path) else { return [] }
        return names.sorted().map { name in
            let child = url.appendingPathComponent(name)
            return (child, (try? fm.attributesOfItem(atPath: child.path))?[.type] as? FileAttributeType)
        }
    }
}
