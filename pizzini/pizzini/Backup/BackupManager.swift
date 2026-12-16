import CryptoKit
import Foundation
import Observation
import PizziniCryptoCore
import SwiftUI
import UniformTypeIdentifiers

/// How often the app reminds the user to make a backup (Settings, "Backup
/// reminder"). The reminder is an in-app banner; Pizzini sends no notification
/// for it.
enum BackupReminder: String, CaseIterable, Identifiable {
    case off, daily, weekly
    var id: String { rawValue }

    var interval: TimeInterval? {
        switch self {
        case .off: nil
        case .daily: 24 * 60 * 60
        case .weekly: 7 * 24 * 60 * 60
        }
    }

    var title: String {
        switch self {
        case .off: String(localized: "Off", comment: "Option of the backup reminder setting: never remind")
        case .daily: String(localized: "Daily", comment: "Option of the backup reminder setting: remind every day")
        case .weekly: String(localized: "Weekly", comment: "Option of the backup reminder setting: remind every week")
        }
    }
}

/// The key material of the backup set that stays on this device: the Argon2id
/// output for the current recovery key, its salt and the parameters. The recovery
/// key itself is never stored; this value cannot be turned back into it. It lets
/// the app write later backups without asking for the key again, in the Keychain
/// with `ThisDeviceOnly` accessibility, readable only while the phone is unlocked on iOS (see `Keychain`), so it is neither synced
/// nor part of a device backup. Erased by the duress wipe.
nonisolated enum BackupKeyStore {
    static let account = "backup-set-key"

    struct Material: Equatable {
        var params: Argon2id.Params
        var setSalt: Data
        var setKey: Data
    }

    /// Whether a set key may exist. A locked phone makes the row unreadable, which
    /// must not look like "backups are off": setting up again would replace the key.
    static func isConfigured() -> Bool {
        if case .notFound = Keychain.lookup(account: account) { return false }
        return true
    }

    static func load() -> Material? {
        guard let d = Keychain.lookup(account: account).data, d.count == 1 + 12 + 32 + 32, d[d.startIndex] == 1 else { return nil }
        var r = ByteReader(d)
        guard (try? r.u8()) == 1,
              let m = try? r.u32(), let t = try? r.u32(), let p = try? r.u32(),
              let salt = try? r.take(32), let key = try? r.take(32) else { return nil }
        return Material(params: Argon2id.Params(memoryKiB: m, timeIterations: t, parallelism: p), setSalt: salt, setKey: key)
    }

    @discardableResult
    static func save(_ m: Material) -> Bool {
        var d = Data([1])
        d.appendBE(m.params.memoryKiB); d.appendBE(m.params.timeIterations); d.appendBE(m.params.parallelism)
        d.append(m.setSalt); d.append(m.setKey)
        return Keychain.write(d, account: account, accessibility: .foregroundOnly)
    }

    @discardableResult
    static func erase() -> Bool { Keychain.delete(account: account) }
}

/// Backup state for the Settings screen and the reminder banner.
@MainActor
@Observable
final class BackupManager {
    static let shared = BackupManager()

    private enum Key {
        static let reminder = "pizzini.backup.reminder"
        static let last = "pizzini.backup.lastAt"
        static let enabledAt = "pizzini.backup.enabledAt"
    }

    private(set) var isEnabled: Bool
    private(set) var lastBackupAt: Date?
    var reminder: BackupReminder {
        didSet { UserDefaults.standard.set(reminder.rawValue, forKey: Key.reminder) }
    }

    init() {
        // A backup file or import staging left by a run that never finished.
        BackupTempFiles.purge()
        let d = UserDefaults.standard
        isEnabled = BackupKeyStore.isConfigured()
        lastBackupAt = (d.object(forKey: Key.last) as? Double).map { Date(timeIntervalSince1970: $0) }
        reminder = BackupReminder(rawValue: d.string(forKey: Key.reminder) ?? "") ?? .off
    }

    /// Re-read everything (after a wipe or an import).
    func reload() {
        let d = UserDefaults.standard
        isEnabled = BackupKeyStore.isConfigured()
        lastBackupAt = (d.object(forKey: Key.last) as? Double).map { Date(timeIntervalSince1970: $0) }
        reminder = BackupReminder(rawValue: d.string(forKey: Key.reminder) ?? "") ?? .off
    }

    /// Whether the in-app reminder should show. With no backup yet the clock
    /// starts when backups were turned on.
    nonisolated static func isReminderDue(
        enabled: Bool, reminder: BackupReminder, lastBackup: Date?, enabledAt: Date?, now: Date,
    ) -> Bool {
        guard enabled, let interval = reminder.interval else { return false }
        guard let reference = lastBackup ?? enabledAt else { return false }
        return now.timeIntervalSince(reference) >= interval
    }

    func reminderDue(now: Date = Date()) -> Bool {
        let enabledAt = (UserDefaults.standard.object(forKey: Key.enabledAt) as? Double).map { Date(timeIntervalSince1970: $0) }
        return Self.isReminderDue(enabled: isEnabled, reminder: reminder, lastBackup: lastBackupAt, enabledAt: enabledAt, now: now)
    }

    // MARK: Enabling and re-keying

    /// Make `key` the key of the backup set from now on: derive the set key
    /// (Argon2id, about a second, off the main thread) and keep it in the
    /// Keychain. Backups written under an earlier key stay readable only with
    /// that earlier key.
    func enable(with key: RecoveryKey) async throws {
        var salt = [UInt8](repeating: 0, count: BackupHeader.saltLength)
        guard SecRandomCopyBytes(kSecRandomDefault, salt.count, &salt) == errSecSuccess else { throw BackupError.writerMisuse }
        let saltData = Data(salt)
        let params = BackupCrypto.productionParams
        let keyBytes = key.bytes
        let derived = try await Task.detached(priority: .userInitiated) {
            try BackupCrypto.deriveSetKey(recoveryKey: keyBytes, setSalt: saltData, params: params)
        }.value
        let material = BackupKeyStore.Material(params: params, setSalt: saltData, setKey: derived.withUnsafeBytes { Data($0) })
        guard BackupKeyStore.save(material) else { throw BackupError.writerMisuse }
        let d = UserDefaults.standard
        d.set(Date().timeIntervalSince1970, forKey: Key.enabledAt)
        d.removeObject(forKey: Key.last)
        lastBackupAt = nil
        isEnabled = true
    }

    func disable() {
        BackupKeyStore.erase()
        UserDefaults.standard.removeObject(forKey: Key.enabledAt)
        isEnabled = false
    }

    func markBackupCompleted(at date: Date = Date()) {
        UserDefaults.standard.set(date.timeIntervalSince1970, forKey: Key.last)
        lastBackupAt = date
    }

    // MARK: Creating a backup

    /// Write a verified backup file into the temporary directory and return its
    /// URL. The caller offers it to the Files app (`fileExporter`) and calls
    /// `markBackupCompleted` and `discard(_:)` afterwards.
    func createBackupFile() async throws -> URL {
        guard let material = BackupKeyStore.load(), let store = SQLiteStorage.shared else { throw BackupError.writerMisuse }
        let root = try? AttachmentSandbox.root()
        let plan = try SnapshotExporter.plan(db: store.db, kind: .backup, attachmentsRoot: root)
        let stamp = Self.fileNameFormatter.string(from: Date())
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("Pizzini-backup-\(stamp).pzbackup")
        try await Task.detached(priority: .utility) {
            let setKey = SymmetricKey(data: material.setKey)
            let writer = try BackupFileWriter(
                url: url, setKey: setKey, setSalt: material.setSalt, params: material.params,
                totalPlaintextLength: plan.totalLength,
            )
            do {
                try await plan.produce { try writer.write(chunk: $0) }
                try writer.finish()
                // Read it back before it is offered: a backup nobody can open is worse than none.
                let reader = try BackupFileReader(url: url)
                reader.open(setKey: setKey)
                _ = try SnapshotImporter.verify(reader)
            } catch {
                writer.abort()
                throw error
            }
        }.value
        return url
    }

    func discard(_ url: URL) { try? FileManager.default.removeItem(at: url) }

    private static let fileNameFormatter: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd-HHmm"
        return f
    }()
}

/// The file the Files app saves: it wraps the finished backup in the temporary
/// directory without loading it into memory.
struct BackupFileDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.data] }
    static var writableContentTypes: [UTType] { [.data] }
    let url: URL

    init(url: URL) { self.url = url }
    init(configuration: ReadConfiguration) throws { throw CocoaError(.fileReadUnsupportedScheme) }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        try FileWrapper(url: url, options: [])
    }
}

// MARK: - Restore

/// Restoring a backup on a fresh install (onboarding, "Restore from backup").
@MainActor
@Observable
final class RestoreFlow {
    enum Failure: Equatable {
        case recoveryKeyIncomplete
        case recoveryKeyInvalid
        case wrongKeyOrDamaged
        case damaged
        case notABackup
        case newerThanApp
        case notEmpty
        /// The backup predates device keys: restoring it would make a new device list key.
        case listKeyWouldBeRenewed
        case other

        var message: String {
            switch self {
            case .listKeyWouldBeRenewed:
                String(localized: "This backup was made before Pizzini gave your devices their own keys, so it does not contain the key that signs your device list. Your contacts have already saved that key from the newer version of the app on your old phone. If you restore this backup anyway, Pizzini makes a new key and your contacts ignore your device lists until you and each contact add each other again with a new QR code. Messages still arrive normally. The better way is to restore a newer backup. If there is none, you can restore this one anyway, or start with a new identity and compare safety numbers with your contacts again. Nothing has been restored yet.", comment: "Explanation on the restore screen when the chosen backup was made before device keys existed. Offers: restore a newer backup, restore anyway, or start new")
            case .recoveryKeyIncomplete:
                String(localized: "The recovery key has 32 characters in 8 groups of 4. Check that you entered all of them.", comment: "Error when restoring a backup: the typed recovery key has the wrong length")
            case .recoveryKeyInvalid:
                String(localized: "That recovery key has a typing mistake. Compare it with what you wrote down.", comment: "Error when restoring a backup: the recovery key's check characters do not match, so a character is wrong")
            case .wrongKeyOrDamaged:
                String(localized: "This recovery key does not open this backup, or the file is damaged. Make sure you use the key shown when this backup was made.", comment: "Error when restoring a backup: the file could not be decrypted")
            case .damaged:
                String(localized: "The backup file is damaged or incomplete. Nothing was restored.", comment: "Error when restoring a backup: the file failed an integrity check")
            case .notABackup:
                String(localized: "This file is not a Pizzini backup.", comment: "Error when restoring a backup: the chosen file has the wrong format")
            case .newerThanApp:
                String(localized: "This backup was made by a newer version of Pizzini. Update the app and try again.", comment: "Error when restoring a backup: the backup needs a newer app version")
            case .notEmpty:
                String(localized: "Pizzini already has data on this phone. A backup can only be restored on a fresh install.", comment: "Error when restoring a backup: the app is not empty")
            case .other:
                String(localized: "The backup could not be restored. Nothing was changed.", comment: "Generic error when restoring a backup fails")
            }
        }
    }

    enum Phase: Equatable {
        case idle
        case working
        case done(backupDate: Date)
        case failed(Failure)
    }

    private(set) var phase: Phase = .idle

    func reset() { phase = .idle }

    /// The user chose to restore a backup that predates device keys although it cannot bring back the list key.
    var acceptNewListKey = false

    func restore(from url: URL, recoveryKeyText: String) async {
        phase = .working
        let key: RecoveryKey
        switch RecoveryKey.parse(recoveryKeyText) {
        case .success(let k): key = k
        case .failure(.wrongLength): phase = .failed(.recoveryKeyIncomplete); return
        case .failure: phase = .failed(.recoveryKeyInvalid); return
        }
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        do {
            let reader = try BackupFileReader(url: url)
            let created = Date(timeIntervalSince1970: Double(reader.header.createdAtMs) / 1000)
            // Argon2id and the full decrypt/verify pass run off the main thread.
            let summary: SnapshotSummary = try await Task.detached(priority: .userInitiated) {
                try reader.open(recoveryKey: key)
                return try SnapshotImporter.verify(reader)
            }.value
            guard let store = SQLiteStorage.shared else { throw SnapshotError.storage("not bootstrapped") }
            let root = try AttachmentSandbox.root()
            try SnapshotImporter.apply(
                reader, verified: summary, db: store.db,
                attachmentsRoot: root, stagingParent: root.deletingLastPathComponent(),
                acceptNewListKey: acceptNewListKey,
            )
            ChatStore.shared.adoptImportedSnapshot(kind: .backup)
            BackupManager.shared.reload()
            phase = .done(backupDate: created)
        } catch let e as BackupError {
            switch e {
            case .notABackup, .unsupportedVersion, .malformedHeader, .unacceptableKDFParameters: phase = .failed(.notABackup)
            case .wrongKeyOrDamaged: phase = .failed(.wrongKeyOrDamaged)
            default: phase = .failed(.damaged)
            }
        } catch let e as SnapshotError {
            switch e {
            case .newerThanApp: phase = .failed(.newerThanApp)
            case .listKeyWouldBeRenewed: phase = .failed(.listKeyWouldBeRenewed)
            case .notEmptyInstall: phase = .failed(.notEmpty)
            case .notASnapshot: phase = .failed(.notABackup)
            case .hashMismatch, .malformed, .chunkOrderViolation: phase = .failed(.damaged)
            default: phase = .failed(.other)
            }
        } catch {
            phase = .failed(.other)
        }
    }
}

/// Files a backup, a transfer or an import leaves in the temporary directory
/// and next to the attachment folder while they run: `Pizzini-backup-*.pzbackup`,
/// `pizzini-spool-*` and `pizzini-import-*`. They hold chat data, so the wipe
/// removes them and the app removes strays at launch.
nonisolated enum BackupTempFiles {
    static let prefixes = ["Pizzini-backup-", "pizzini-spool-", "pizzini-import-"]

    static func isOurs(_ name: String) -> Bool { prefixes.contains { name.hasPrefix($0) } }

    static var defaultDirectories: [URL] {
        var dirs = [FileManager.default.temporaryDirectory]
        if let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first {
            dirs.append(support)
        }
        return dirs
    }

    /// Remove every such file or directory directly inside `directories`.
    /// Returns how many entries were removed.
    @discardableResult
    static func purge(in directories: [URL] = defaultDirectories) -> Int {
        let fm = FileManager.default
        var removed = 0
        for dir in directories {
            guard let names = try? fm.contentsOfDirectory(atPath: dir.path) else { continue }
            for name in names where isOurs(name) {
                if (try? fm.removeItem(at: dir.appendingPathComponent(name))) != nil { removed += 1 }
            }
        }
        return removed
    }
}
