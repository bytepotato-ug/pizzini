import Foundation
import PizziniCryptoCore

extension SQLiteStorage {
    /// What the orphan clean-up may delete. Production uses `.live`; tests
    /// pass recorders so no real database or Keychain row is touched.
    struct OrphanActions {
        var unlinkDatabase: () -> Void
        var eraseKeyMaterial: () -> Void
        var eraseAllPasscodes: () -> Void
        var passcodeRowsPresent: () -> Bool
        /// Clears the failed-attempt counter. The counter row lives in the
        /// Keychain and can outlive a reinstall like the code rows do; left
        /// behind it would throttle the next code the user sets.
        var resetLockoutCounter: () -> Void = {}
        /// Removes the attachment tree and the staging folder. Their files are
        /// sealed under a key derived from the key material, so without that
        /// material they are unreadable, and with no database nothing refers
        /// to them: the tree only exists while database and key both do.
        var eraseAttachments: () -> Void = {}

        static let live = OrphanActions(
            unlinkDatabase: { SQLiteStorage.unlinkDatabaseFiles() },
            eraseKeyMaterial: { DBKey.eraseKeyMaterial() },
            eraseAllPasscodes: { AppPasscode.eraseAll() },
            passcodeRowsPresent: { AppPasscode.anyRowPresent() },
            resetLockoutCounter: { PasscodeLockoutStore.reset() },
            eraseAttachments: {
                AttachmentSandbox.eraseEverything()
                AttachmentStaging.purge()
            },
        )
    }

    /// Status reported when the database folder itself cannot be read: the
    /// same condition a locked Keychain row has (protected data is not
    /// available yet).
    static let protectedDataUnavailableStatus: OSStatus = errSecInteractionNotAllowed

    /// Clean up what an interrupted wipe (or a reinstall) leaves behind,
    /// but only on a definite answer. A Keychain row that cannot be read
    /// right now (before the first unlock after a restart, for example) is
    /// not a row that is gone: that case throws
    /// `BootstrapError.keychainUnavailable` before anything is deleted, and
    /// so does an unreadable database folder (a file that "does not exist"
    /// in a folder that cannot be listed is not known to be missing).
    ///
    /// - Orphan 1: database file exists, key material definitely absent.
    ///   An interrupted duress wipe after the key erase but before the file
    ///   unlink leaves exactly this. Unlink the database AND drop leftover
    ///   passcode slots, so the next launch is a clean fresh install.
    /// - Orphan 2: no database file, key material present (the Keychain
    ///   survives an uninstall). The material is a ghost with nothing to
    ///   decrypt: erase it with the passcode slots.
    /// - Reconciliation 3: no file, no key material, passcode slots still
    ///   there (a wipe killed between the slot erase and the unlink, or any
    ///   partial variant): drop the slots so the surface equals a clean install.
    ///
    /// Whatever the case, unless the database file AND the key material are
    /// both present, the attachment tree goes too: a wipe that stopped after
    /// the keys but before the files must not leave them behind.
    static func reconcileOrphans(
        path: String,
        keyState: () -> DBKey.KeyMaterialState = { DBKey.keyMaterialState },
        fileExists: (String) -> Bool = { FileManager.default.fileExists(atPath: $0) },
        parentReadable: (String) -> Bool = { (try? FileManager.default.attributesOfItem(atPath: $0)) != nil },
        actions: OrphanActions = .live,
    ) throws {
        /// True = key material present, false = definitely absent, throws = could not be read.
        func keyMaterialPresent() throws -> Bool {
            switch keyState() {
            case .present: return true
            case .absent: return false
            case .unavailable(let status): throw BootstrapError.keychainUnavailable(status: status)
            }
        }
        // Resolve the Keychain question first so that an unreadable Keychain never gets as far as touching a file.
        _ = try keyMaterialPresent()
        let parent = (path as NSString).deletingLastPathComponent
        guard parentReadable(parent) else {
            throw BootstrapError.keychainUnavailable(status: protectedDataUnavailableStatus)
        }

        if try !(fileExists(path) && keyMaterialPresent()) {
            actions.eraseAttachments()
        }
        if fileExists(path), try !keyMaterialPresent() {
            actions.unlinkDatabase()
            actions.eraseAllPasscodes()
            actions.resetLockoutCounter()
        }
        if !fileExists(path), try keyMaterialPresent() {
            actions.eraseKeyMaterial()
            actions.eraseAllPasscodes()
            actions.resetLockoutCounter()
        }
        if !fileExists(path), try !keyMaterialPresent(), actions.passcodeRowsPresent() {
            actions.eraseAllPasscodes()
            actions.resetLockoutCounter()
        }
    }
}
