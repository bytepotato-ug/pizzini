import CryptoKit
import Foundation
@testable import pizzini

/// One fixed sealing key for every test that stores attachment files, so the
/// tests do not depend on the Keychain or the database seed. Installing is
/// idempotent and the key never changes within a process, which keeps tests
/// that run in parallel consistent with each other.
nonisolated enum SealingTestSupport {
    static let key = SymmetricKey(data: Data(repeating: 0x5A, count: 32))

    private static let installed: Bool = {
        AttachmentVault.installForTesting(AttachmentVault(derive: { key }))
        return true
    }()

    /// Call before anything that seals or opens an attachment file.
    static func install() {
        _ = installed
    }

    /// Plaintext of a stored (sealed) attachment file.
    static func read(_ url: URL) throws -> Data {
        install()
        return try SealedFile.read(url: url)
    }

    static func text(_ url: URL) throws -> String {
        String(decoding: try read(url), as: UTF8.self)
    }
}
