import CryptoKit
import Foundation
import Security

/// One attachment file at rest: a single ChaCha20-Poly1305 seal over the whole
/// plaintext, so the files hold nothing readable without the key that
/// `AttachmentVault` derives from the database seed.
///
/// Layout (33 bytes of overhead, so at most 64 MiB of payload plus 33):
///
///     magic   4 bytes  "PZSF"
///     version 1 byte   0x01
///     nonce  12 bytes  random
///     ciphertext, then the 16 byte tag
///
/// The associated data is a fixed label plus the path of the file relative to
/// the `attachments/` root. A sealed file copied to another path therefore
/// fails to open, which keeps one message's file from being substituted for
/// another's. There is deliberately no plaintext fallback: a file without the
/// magic is not a valid file, and a write that cannot get the key fails.
nonisolated enum SealedFile {
    static let magic: [UInt8] = [0x50, 0x5A, 0x53, 0x46]
    static let version: UInt8 = 1
    static let nonceLength = 12
    static let tagLength = 16
    /// magic + version + nonce + tag.
    static let overhead = 4 + 1 + nonceLength + tagLength
    /// Largest plaintext a sealed file may carry.
    static let maxPlainBytes = 64 * 1024 * 1024
    static let aadLabel = "pizzini.attachment-file.v1"

    enum SealError: Error, Equatable {
        /// The URL is not below the attachments root, so no path can be bound.
        case outsideRoot
        /// No magic, an unknown version, or shorter than the fixed overhead.
        case notSealed
        /// The tag did not verify: wrong key, wrong path, or changed bytes.
        case authenticationFailed
        case tooLarge
        case randomFailed
        case writeFailed
    }

    // MARK: Write and read with an explicit key

    /// Seals `plain` and writes it to `url` (atomically, with the protection
    /// class the plaintext files had). The parent directory must exist.
    static func write(_ plain: Data, to url: URL, root: URL, key: SymmetricKey) throws {
        guard plain.count <= maxPlainBytes else { throw SealError.tooLarge }
        let aad = try associatedData(for: url, root: root)
        var nonceBytes = [UInt8](repeating: 0, count: nonceLength)
        guard SecRandomCopyBytes(kSecRandomDefault, nonceBytes.count, &nonceBytes) == errSecSuccess else {
            throw SealError.randomFailed
        }
        let box = try ChaChaPoly.seal(plain, using: key, nonce: ChaChaPoly.Nonce(data: nonceBytes), authenticating: aad)
        var out = Data(capacity: plain.count + overhead)
        out.append(contentsOf: magic)
        out.append(version)
        out.append(contentsOf: nonceBytes)
        out.append(box.ciphertext)
        out.append(box.tag)
        do {
            try out.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        } catch {
            throw SealError.writeFailed
        }
    }

    /// Reads and opens the file at `url`.
    static func read(url: URL, root: URL, key: SymmetricKey) throws -> Data {
        let aad = try associatedData(for: url, root: root)
        let raw = try Data(contentsOf: url)
        guard raw.count >= overhead, raw.count - overhead <= maxPlainBytes else {
            throw raw.count < overhead ? SealError.notSealed : SealError.tooLarge
        }
        let base = raw.startIndex
        guard Array(raw[base ..< base + 4]) == magic, raw[base + 4] == version else {
            throw SealError.notSealed
        }
        do {
            let nonce = try ChaChaPoly.Nonce(data: raw[base + 5 ..< base + 5 + nonceLength])
            let cipherEnd = raw.endIndex - tagLength
            let box = try ChaChaPoly.SealedBox(
                nonce: nonce,
                ciphertext: raw[base + 5 + nonceLength ..< cipherEnd],
                tag: raw[cipherEnd ..< raw.endIndex],
            )
            return try ChaChaPoly.open(box, using: key, authenticating: aad)
        } catch {
            throw SealError.authenticationFailed
        }
    }

    // MARK: Write and read with the app's vault and sandbox

    static func write(_ plain: Data, to url: URL) throws {
        try write(plain, to: url, root: AttachmentSandbox.root(), key: AttachmentVault.shared.key())
    }

    static func read(url: URL) throws -> Data {
        try read(url: url, root: AttachmentSandbox.root(), key: AttachmentVault.shared.key())
    }

    // MARK: Size

    /// Plaintext size of a sealed file, from its length alone; `nil` when the
    /// file is missing, too short, or does not start with the magic. Cheap
    /// enough for sizing a backup without opening every file.
    static func plainSize(of url: URL) -> UInt64? {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return nil }
        defer { try? handle.close() }
        guard let head = try? handle.read(upToCount: 5), head.count == 5,
              Array(head.prefix(4)) == magic, head[head.startIndex + 4] == version,
              let size = (try? FileManager.default.attributesOfItem(atPath: url.path))?[.size] as? UInt64,
              size >= UInt64(overhead)
        else { return nil }
        return size - UInt64(overhead)
    }

    /// Whether `url` starts with the sealed magic and version.
    static func isSealed(_ url: URL) -> Bool {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? handle.close() }
        guard let head = try? handle.read(upToCount: 5), head.count == 5 else { return false }
        return Array(head.prefix(4)) == magic && head[head.startIndex + 4] == version
    }

    // MARK: Path binding

    /// Label plus the path below `root`, components joined with `/`. The
    /// parent directory is resolved (not the leaf, which may not exist yet) so
    /// the iOS `/var` to `/private/var` link cannot make one file look like it
    /// lives at two paths.
    static func associatedData(for url: URL, root: URL) throws -> Data {
        let rootParts = root.standardizedFileURL.resolvingSymlinksInPath().pathComponents
        let parent = url.deletingLastPathComponent().standardizedFileURL.resolvingSymlinksInPath()
        let parts = parent.pathComponents + [url.lastPathComponent]
        guard parts.count > rootParts.count, Array(parts.prefix(rootParts.count)) == rootParts else {
            throw SealError.outsideRoot
        }
        let relative = parts.dropFirst(rootParts.count).joined(separator: "/")
        return Data(aadLabel.utf8) + Data(relative.utf8)
    }
}
