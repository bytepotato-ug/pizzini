import CryptoKit
import Foundation

/// Holds the key that seals attachment files, in memory only.
///
/// The key is derived from the database seed (see
/// `DBKey.deriveAttachmentSealingKey`), cached after the first use so the
/// Secure Enclave is not asked for every chunk, and dropped by `forget()`.
/// Nothing is ever written to disk: after a wipe or a reinstall the seed is
/// gone, so a freshly derived key cannot open files sealed before.
///
/// All state sits behind one lock because chunks are sealed and opened from
/// several queues. The derivation runs under the lock on purpose: a
/// `forget()` that races with a first derivation then either runs before it
/// (the next `key()` derives again) or after it (the cache is cleared), and
/// can never be overtaken by a stale store.
nonisolated final class AttachmentVault: @unchecked Sendable {
    /// The vault the app uses. Only a debug build can swap it, so tests can
    /// run without the real Keychain; a release build always has the one
    /// vault that derives from the database seed.
    nonisolated(unsafe) private(set) static var shared = AttachmentVault()

    #if DEBUG
    /// Replaces the shared vault. Meant to be called once, early, with a
    /// fixed test key, so every file the process seals uses the same key.
    static func installForTesting(_ vault: AttachmentVault) {
        shared = vault
    }
    #endif

    private let lock = NSLock()
    private var cached: SymmetricKey?
    private let derive: @Sendable () throws -> SymmetricKey

    /// `derive` is the seam for tests; the app uses the database seed.
    init(derive: @escaping @Sendable () throws -> SymmetricKey = { try DBKey.deriveAttachmentSealingKey() }) {
        self.derive = derive
    }

    /// The sealing key. Throws when it cannot be derived (for example the
    /// Keychain is locked): callers must fail the write, never fall back to
    /// plaintext.
    func key() throws -> SymmetricKey {
        lock.lock()
        defer { lock.unlock() }
        if let cached { return cached }
        let fresh = try derive()
        cached = fresh
        return fresh
    }

    /// Drops the cached key. The wipe calls this first, before the key
    /// material is deleted.
    func forget() {
        lock.lock()
        cached = nil
        lock.unlock()
    }

    /// Whether a key is currently held. For tests and diagnostics.
    var isLoaded: Bool {
        lock.lock()
        defer { lock.unlock() }
        return cached != nil
    }
}
