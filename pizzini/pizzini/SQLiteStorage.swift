import Foundation
import os
import PizziniCryptoCore
import PizziniDB

/// SQLCipher store + at-rest key-rotation log channel. Console.app
/// filter: `subsystem:app.pizzini category:storage`. Error bodies
/// are `privacy: .private` so the SQLCipher / SQLite error text
/// (which can include column names, constraint identifiers, file
/// paths) is redacted in sysdiagnose, matching the threat-model
/// concern documented in `PrivateLog.swift`.
private let storageLog = Logger(subsystem: "app.pizzini", category: "storage")

/// SQLCipher-backed implementation of Pizzini's on-disk store.
///
/// Owns one open `Database` connection for the lifetime of the app,
/// keyed by `DBKey.deriveKey()` (Secure-Enclave-wrapped seed → Argon2id
/// → 32-byte SQLCipher key).
///
/// API shape: per-row mutators rather than whole-state writes. Every
/// `AppState` / `OutboxStore` mutation in `ChatStore` maps to exactly
/// one row-scoped `INSERT` / `UPDATE` / `DELETE` against the schema.
/// The whole-state `loadAppState` / `loadOutbox` paths exist only
/// for bootstrap on cold launch and for the Keychain → SQLCipher
/// migration runner.
///
/// Threading: `@MainActor`-isolated to match the existing ChatStore
/// callers. Every method on this type may only be called from the
/// main actor. The SQLite connection itself is serialized by
/// SQLCipher's full-mutex compile flag; the main-actor isolation is
/// the additional Swift-language guarantee that no other actor can
/// touch it concurrently.
@MainActor
final class SQLiteStorage {
    /// The singleton store. Initialized once via `bootstrap()`,
    /// thereafter accessible from any main-actor code via `shared`.
    /// Force-unwrapped on access — `bootstrap()` runs at app startup
    /// and must succeed before any UI code reaches a Storage call.
    private(set) static var shared: SQLiteStorage!

    let db: Database

    /// Filesystem location of the encrypted database. Returned for
    /// the future cryptographic-erasure path which `unlink`s this
    /// file alongside `DBKey.eraseKeyMaterial()`.
    let databasePath: String

    private init(db: Database, path: String) {
        self.db = db
        self.databasePath = path
    }

    // MARK: - Rollback detection (RollbackGuard.swift)

    /// What the comparison with the Keychain counter found at open. `.initialized` until the guard is attached.
    private(set) var rollbackVerdict: RollbackVerdict = .initialized
    private var rollbackTracker: RollbackTracker?

    /// The last write of the generation to the Keychain failed: the protection is off until one works.
    var rollbackCounterFailing: Bool { rollbackTracker?.failing ?? false }

    /// Compare the generation of the database with the counter outside it and follow every commit from now on. A database
    /// error here is logged and leaves the guard off (a store that does not open is worse than a store without the guard); the
    /// SQL is the same for every install, so a test finds such an error long before a user does.
    fileprivate func attachRollbackGuard(counter: RollbackCounterStore) throws {
        do {
            let a = try RollbackGuard.attach(to: db, counter: counter)
            rollbackVerdict = a.verdict
            rollbackTracker = a.tracker
            if a.verdict.isRegression {
                storageLog.error("local state is older than this device's last commit: sessions will be renewed")
            }
        } catch let unreadable as RollbackGuard.CounterUnavailable {
            // The counter could not be read, which is not the same as "no counter": opening the store now would run it
            // unguarded for the whole launch. The caller postpones the open and tries again once the Keychain is readable.
            throw BootstrapError.keychainUnavailable(status: unreadable.status)
        } catch {
            storageLog.error("rollback guard not attached: \(String(describing: error), privacy: .private)")
        }
    }

    /// The session refresh after a detected rollback is still owed (it is recorded in the database until it has run).
    func rollbackTaskPending() -> Bool { (try? RollbackGuard.metaExists(db, RollbackGuard.taskKey)) ?? false }
    func rollbackNoticePending() -> Bool { (try? RollbackGuard.metaExists(db, RollbackGuard.noticeKey)) ?? false }
    func rollbackTaskDone() { try? RollbackGuard.deleteMeta(db, RollbackGuard.taskKey) }
    func rollbackNoticeSeen() { try? RollbackGuard.deleteMeta(db, RollbackGuard.noticeKey) }

    /// Bootstrap outcomes that the host (`AppDelegate` / `ChatStore`)
    /// must treat as an explicit unrecoverable state rather than
    /// degrading silently into an `AppState()`-defaults session.
    enum BootstrapError: Error {
        /// The on-disk database exists but no key the code can
        /// derive — stored params, the staged rotation salt, or any
        /// historically-shipped preset — opens it. Either the SE key
        /// handle is gone (Keychain restored onto hardware whose SE
        /// can't reproduce it) or the persisted material has been
        /// tampered with. The app must NOT proceed to construct a
        /// live store against defaults: the in-memory security
        /// posture would be weaker than what is encrypted on disk.
        case keyMaterialUnavailable(detail: String)
        /// The database was written by a NEWER build than this one (its
        /// `user_version` is ahead of this code). Nothing is deleted or
        /// changed: the user's identity, messages, key material and
        /// passcode stay exactly as they are, the store is not opened,
        /// and the app shows an "install the current version" screen.
        /// This protects against a TestFlight or App Store downgrade
        /// wiping the identity. (Builds that predate this change still
        /// wipe on a version mismatch; the protection exists only from
        /// builds that contain it.)
        case dataNewerThanApp(onDisk: Int32, code: Int32)
        /// Something the start has to look at could not be read right now
        /// (a Keychain row before the first unlock after a restart, the
        /// database folder). That is not the same as "not there": nothing
        /// was deleted, created or changed, and `Storage` tries again when
        /// the device lets the app read its protected data.
        case keychainUnavailable(status: OSStatus)
    }

#if DEBUG
    /// Test-only entry point: bypass DBKey + the Keychain-bound
    /// derivation chain. Tests pass an opened `Database` (typically
    /// pointed at `NSTemporaryDirectory()`) and a fresh raw key.
    /// The migration runner is invoked here so the schema lands
    /// before the test touches the singleton.
    ///
    /// Gated on `#if DEBUG` so the symbols are absent from release
    /// builds — an in-process attacker can't pivot through them.
    @discardableResult
    static func _bootstrapForTesting(
        path: String, rawKey: Data, rollbackCounter: RollbackCounterStore? = nil, migrateTo target: Int32 = Schema.currentVersion,
    ) throws -> SQLiteStorage {
        let db = try Database(path: path, rawKey: rawKey)
        try Migrator.run(on: db, target: target)
        let inst = SQLiteStorage(db: db, path: path)
        if let rollbackCounter { try inst.attachRollbackGuard(counter: rollbackCounter) }
        shared = inst
        return inst
    }

    /// Test-only teardown — drop the singleton reference. Used by
    /// tests that want to assert "no SQLiteStorage initialised"
    /// behaviour or to reset between test cases.
    static func _resetForTesting() {
        shared = nil
        // Also clear the process-global bootstrap/cold-load error
        // statics on `Storage` — they outlive a single test otherwise
        // and would leak unrecoverable-state into the next test's
        // `ChatStore.init`.
        Storage._resetStaticsForTesting()
    }
#endif

    /// Open (or create) the SQLCipher database. Idempotent — calling
    /// twice in a single process is a programmer bug and trips a
    /// precondition. The expected lifecycle is one call from
    /// `pizziniApp.init`-equivalent code, before any UI surface
    /// reads from `Storage`.
    ///
    /// **Orphan-wipe recovery.** If a `.sqlite` file exists on disk
    /// AND no SE-wrap row is present in Keychain, the prior duress
    /// wipe was interrupted between "unlink DB" and "erase keys" (or
    /// the user has a Keychain-restored backup pointing at a DB the
    /// keys can no longer decrypt). Either way the DB file is unusable
    /// — unlink it before deriving fresh key material so the next
    /// open produces a clean database. That clean-up only runs on a
    /// definite answer (`reconcileOrphans`); a Keychain that cannot be
    /// read yet throws `BootstrapError.keychainUnavailable` and changes nothing.
    static func bootstrap() throws {
        precondition(shared == nil, "SQLiteStorage.bootstrap called twice")
        let path = try databaseURL().path
        try ensureParentDirectory()

        let fm = FileManager.default
        try reconcileOrphans(path: path)

        // Run Argon2id with the same params the DB was originally
        // keyed under. On first launch `loadStoredParams()` returns
        // the production preset; on subsequent launches it returns
        // what was persisted at first keying so a future tuning
        // bump doesn't break existing installs.
        let params = DBKey.loadStoredParams()

        // Open the database, with a recovery walk for the cases where
        // the stored-params-derived key does NOT open the on-disk DB:
        //   1. A rotation crash between `db.rekey` and the salt
        //      promotion left the DB encrypted under a salt only
        //      present in the staging slot — retry with the staged
        //      salt (and promote it on success).
        //   2. A tampered-but-floor-passing params row (or a stored
        //      preset that predates a tuning bump) — retry under each
        //      historically-shipped preset.
        // Only if EVERY candidate fails the SQLCipher smoke-read do we
        // give up: that means no key the code can derive opens the
        // file, which is an unrecoverable state the host must surface
        // (`BootstrapError.keyMaterialUnavailable`) rather than
        // proceed against `AppState()` defaults.
        let dbFileExists = fm.fileExists(atPath: path)
        let db = try openWithRecovery(path: path, params: params, dbFileExists: dbFileExists)
        try migrateOrRefuse(db)
        let inst = SQLiteStorage(db: db, path: path)
        // Before anything writes: the generation of the database against the counter in the Keychain. Before `shared` is set,
        // so an unreadable counter leaves no half-started store behind (the connection is released with `inst`).
        try inst.attachRollbackGuard(counter: KeychainRollbackCounter())
        shared = inst
        // Re-assert file-protection + iCloud-backup-exclusion on the
        // database files themselves (not just the parent directory).
        // iOS inherits the directory's class for newly-created files,
        // but Apple recommends setting per-file `URLResourceValues`
        // explicitly and the cost is one no-op syscall per file.
        try? inst.reassertDatabaseFileAttributes()

        // Rotate the at-rest encryption key if it's been
        // longer than `DBKey.rotationInterval` since the last
        // rotation. Runs INLINE on bootstrap — Argon2id + rekey +
        // VACUUM total ~1–5 s on a typical DB. That's a one-time
        // cost per week (per launch frequency), paid on the first
        // unlock the rotation window opens. A failure here is
        // logged but non-fatal: the DB is still openable under the
        // current key, so the user keeps working; the next launch
        // re-evaluates `rotationDue` and tries again. Better than
        // refusing to boot the chat over a missed rotation.
        if DBKey.rotationDue() {
            do {
                _ = try DBKey.rotateKeyMaterial(liveDB: db, params: params)
                storageLog.notice("at-rest key rotated")
            } catch {
                storageLog.error("at-rest key rotation FAILED: \(String(describing: error), privacy: .private)")
            }
        }
        // The first reassert ran before any write: the `-wal` and `-shm`
        // sidecars did not exist yet and were skipped. The rollback guard, the
        // migration and a possible rotation have written since, so they exist
        // now and get the same attributes as the main file.
        try? inst.reassertDatabaseFileAttributes()
    }

    /// Bring the schema up to date, or refuse when the database is NEWER
    /// than this build. Refusing deletes nothing: no file, key or passcode
    /// is touched, the connection is simply released, and the caller shows
    /// an "install the current version" screen. (Older builds wiped here.)
    static func migrateOrRefuse(_ db: Database) throws {
        do {
            try Migrator.run(on: db)
        } catch SchemaError.onDiskAheadOfCode(let onDisk, let code) {
            storageLog.error(
                "database is newer than this app (onDisk=\(onDisk, privacy: .public), code=\(code, privacy: .public)); refusing to open, nothing deleted",
            )
            throw BootstrapError.dataNewerThanApp(onDisk: onDisk, code: code)
        }
    }

    /// Open the database, walking a finite set of key candidates if
    /// the stored-params-derived key fails the SQLCipher smoke-read.
    ///
    /// Candidate order:
    ///   1. The stored-params key (the common path; on a fresh
    ///      install this mints the SE wrap / salt and always works).
    ///   2. The staged rotation salt — recovers a DB left encrypted
    ///      under a salt that was never promoted because a rotation
    ///      crashed between `db.rekey` and the salt write. Promoted
    ///      to the live slot on success.
    ///   3. Each historically-shipped Argon2id preset — recovers a DB
    ///      whose params row was tampered to a different (but still
    ///      code-known) preset, or that was keyed before a tuning bump.
    ///
    /// A non-`keyingFailed` `DatabaseError` (open failure, PRAGMA
    /// failure) on a brand-new file propagates immediately — those are
    /// not key-mismatch symptoms. If the file exists and every key
    /// candidate fails — including the case where `DBKey.deriveKey`
    /// itself throws because the SE key handle is gone but the wrap
    /// row persists — throws `BootstrapError.keyMaterialUnavailable`.
    /// When the file does not exist, only the first candidate runs
    /// (a wrong key against a fresh `CREATE` would never `keyingFail`).
    private static func openWithRecovery(
        path: String,
        params: Argon2id.Params,
        dbFileExists: Bool,
    ) throws -> Database {
        // Candidate 1: the stored-params key. `deriveKey` itself can
        // throw — e.g. `DBKeyError.unwrapFailed` when the SE key
        // handle is gone (Keychain restored onto hardware whose SE
        // cannot reproduce it) but the wrap row persists. Against an
        // EXISTING DB file that is exactly the F-K02 unrecoverable
        // state: the key material cannot decrypt the on-disk store.
        // Against a non-existent file it is a genuine fault on a fresh
        // install and propagates as-is.
        let primaryKey: Data
        do {
            primaryKey = try DBKey.deriveKey(params: params)
        } catch DBKey.DBKeyError.keychainUnavailable(let status) {
            // A row that cannot be read right now is no verdict on the key material: postpone, change nothing.
            throw BootstrapError.keychainUnavailable(status: status)
        } catch let dbKeyError as DBKey.DBKeyError {
            guard dbFileExists else { throw dbKeyError }
            throw BootstrapError.keyMaterialUnavailable(
                detail: "key derivation failed against an existing database: \(dbKeyError)",
            )
        }
        do {
            return try Database(path: path, rawKey: primaryKey)
        } catch DatabaseError.keyingFailed(let code) {
            // A wrong key only manifests as `keyingFailed` against an
            // EXISTING encrypted file. If the file did not exist, the
            // open just CREATE'd a fresh DB and a keyingFailed here is
            // a genuine SQLCipher fault, not a recoverable mismatch.
            guard dbFileExists else {
                throw DatabaseError.keyingFailed(code: code)
            }
            storageLog.notice("primary DB key failed smoke-read (code=\(code, privacy: .public)); entering recovery walk")
        }

        // Candidate 2: the staged rotation salt. `try?` flattens the
        // `Data?` return, so a single optional-bind yields the key.
        if let stagedKey = try deriveCandidate({ try DBKey.deriveKeyWithStagedSalt(params: params) }) {
            if let db = try? Database(path: path, rawKey: stagedKey) {
                storageLog.notice("DB opened with staged rotation salt; promoting to live slot")
                DBKey.promoteStagedSalt()
                return db
            }
        }

        // Candidate 3: every historically-shipped preset.
        for preset in DBKey.historicallyShippedParams {
            guard let presetKey = try deriveCandidate({ try DBKey.deriveKey(params: preset, persistParams: false) }) else {
                continue
            }
            if let db = try? Database(path: path, rawKey: presetKey) {
                storageLog.notice("DB opened under a historically-shipped Argon2id preset")
                return db
            }
        }

        // Every code-known key candidate failed the smoke-read. The
        // file is intact but undecryptable by this device — surface
        // it as an explicit unrecoverable state.
        throw BootstrapError.keyMaterialUnavailable(
            detail: "no derivable key opens the on-disk database",
        )
    }

    /// Derive one recovery candidate. A candidate that cannot be derived is skipped (`nil`), except when the cause is an
    /// unreadable Keychain row: that is a reason to postpone the whole open, not to conclude that no key fits.
    private static func deriveCandidate(_ derive: () throws -> Data?) throws -> Data? {
        do {
            return try derive()
        } catch DBKey.DBKeyError.keychainUnavailable(let status) {
            throw BootstrapError.keychainUnavailable(status: status)
        } catch {
            return nil
        }
    }

    /// Unlink the SQLCipher database file + its WAL/SHM sidecars.
    /// Closes the open connection (drops `shared`) so the next
    /// `bootstrap()` call re-opens fresh. Used by the duress wipe
    /// path in `Storage.eraseAndReinitialize` and by the orphan
    /// recovery path in `bootstrap()` itself.
    static func unlinkDatabaseFiles() {
        let fm = FileManager.default
        let path: String
        if let existing = shared {
            path = existing.databasePath
            shared = nil
        } else {
            guard let url = try? databaseURL() else { return }
            path = url.path
        }
        try? fm.removeItem(atPath: path)
        // SQLCipher writes `-wal` and `-shm` siblings for WAL
        // journalling; both must go for the next open to produce a
        // clean database.
        try? fm.removeItem(atPath: path + "-wal")
        try? fm.removeItem(atPath: path + "-shm")
    }

    /// Reset path used by `Storage.resetEverything`. Closes the
    /// connection, deletes the database file, and re-opens fresh.
    /// Key material is unchanged — only the database content is
    /// wiped. Caller is responsible for re-persisting any preserved
    /// settings via the per-row mutators afterwards.
    static func wipeAndReopen() throws {
        unlinkDatabaseFiles()
        try bootstrap()
    }

    /// Set `completeUntilFirstUserAuthentication` + excluded-from-backup
    /// on the live database files. Per-file attributes layer on top of
    /// the parent directory's class — the SHM/WAL sidecars are created
    /// lazily by SQLCipher on first write, so this is called both at
    /// bootstrap (covers the main `.sqlite`) and could be re-run after
    /// the first transaction (covers the sidecars). Setting the same
    /// value is a no-op.
    private func reassertDatabaseFileAttributes() throws {
        Self.reassertFileAttributes(databasePath: databasePath)
    }

    /// The per-file part of `reassertDatabaseFileAttributes`, usable without
    /// an open store. Sidecars that do not exist yet are skipped, which is why
    /// `bootstrap` runs it a second time once the first writes have created them.
    static func reassertFileAttributes(databasePath: String) {
        let paths = [databasePath, databasePath + "-wal", databasePath + "-shm"]
        for p in paths {
            var url = URL(fileURLWithPath: p)
            guard FileManager.default.fileExists(atPath: p) else { continue }
            var v = URLResourceValues()
            v.isExcludedFromBackup = true
            try? url.setResourceValues(v)
            // The protection-class flag is a separate FileManager call.
            try? FileManager.default.setAttributes(
                [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
                ofItemAtPath: p,
            )
        }
    }

    // MARK: - DB location

    private static func databaseURL() throws -> URL {
        let fm = FileManager.default
        guard let appSupport = fm.urls(
            for: .applicationSupportDirectory,
            in: .userDomainMask,
        ).first else {
            throw DBKey.DBKeyError.missingMaterial
        }
        return appSupport
            .appending(path: "pizzini", directoryHint: .isDirectory)
            .appending(path: "pizzini.sqlite", directoryHint: .notDirectory)
    }

    private static func ensureParentDirectory() throws {
        let fm = FileManager.default
        let dir = try databaseURL().deletingLastPathComponent()
        if !fm.fileExists(atPath: dir.path) {
            try fm.createDirectory(
                at: dir,
                withIntermediateDirectories: true,
                attributes: [
                    // Match the attachments sandbox posture: bytes
                    // protected at rest until first unlock, but
                    // accessible to background tasks (NSE wake-ups,
                    // launchedByPush) afterwards. Stricter
                    // `complete` would lock the NSE out of its
                    // unread-count read.
                    .protectionKey: FileProtectionType.completeUntilFirstUserAuthentication,
                ],
            )
        }
        // Re-assert the iCloud-backup-exclusion + protection class on
        // every bootstrap, not just at creation. Setting the same value
        // is a no-op, so this defends against (a) a future code path
        // that creates the directory out-of-band, and (b) any iOS
        // version that demands explicit re-assertion after restore.
        var v = URLResourceValues()
        v.isExcludedFromBackup = true
        var mutable = dir
        try? mutable.setResourceValues(v)
        try? fm.setAttributes(
            [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
            ofItemAtPath: dir.path,
        )
    }

    // MARK: - Held messages

    struct HeldMessage: Equatable {
        let id: Int64
        let scope: Data
        let isGroup: Bool
        let text: String
        let replyTo: Data?
    }

    /// Keep a message that cannot be sent yet (see `Schema.v5HeldMessages`).
    func appendHeldMessage(scope: Data, isGroup: Bool, text: String, replyTo: Data? = nil, at date: Date = Date()) throws {
        let ins = try db.prepare("INSERT INTO held_messages (scope, kind, text, reply_to, created_at) VALUES (?, ?, ?, ?, ?);")
        _ = try ins.bind(scope, at: 1)
        _ = try ins.bind(Int64(isGroup ? 1 : 0), at: 2)
        _ = try ins.bind(text, at: 3)
        _ = try ins.bind(replyTo, at: 4)
        _ = try ins.bind(date.epochMillisecondsClamped(.towardZero), at: 5)
        try ins.run()
    }

    func heldMessages(scope: Data) throws -> [HeldMessage] {
        let s = try db.prepare("SELECT id, scope, kind, text, reply_to FROM held_messages WHERE scope = ? ORDER BY id;")
        _ = try s.bind(scope, at: 1)
        var out: [HeldMessage] = []
        while try s.step() {
            out.append(HeldMessage(id: s.columnInt64(0), scope: s.columnBlob(1) ?? Data(), isGroup: s.columnInt64(2) == 1,
                                   text: s.columnText(3) ?? "", replyTo: s.columnBlob(4)))
        }
        return out
    }

    func deleteHeldMessage(id: Int64) throws {
        let d = try db.prepare("DELETE FROM held_messages WHERE id = ?;")
        _ = try d.bind(id, at: 1)
        try d.run()
    }

    // MARK: - Session refresh log

    /// `kind` values of `session_refresh_log`.
    enum SessionRefreshLogKind: Int64 {
        /// We started a refresh towards the peer (counts against the limits).
        case initiated = 0
        /// We showed the "session renewed" row for an incoming refresh.
        case rowShown = 1
    }

    /// Timestamps (newest last) of log rows for `peer` and `kind` since `since`.
    func sessionRefreshLog(peer: Data, kind: SessionRefreshLogKind, since: Date) throws -> [Date] {
        let stmt = try db.prepare(
            "SELECT attempted_at FROM session_refresh_log WHERE peer = ? AND kind = ? AND attempted_at >= ? ORDER BY attempted_at;"
        )
        _ = try stmt.bind(peer, at: 1)
        _ = try stmt.bind(kind.rawValue, at: 2)
        _ = try stmt.bind(since.epochMillisecondsClamped(.towardZero), at: 3)
        var out: [Date] = []
        while try stmt.step() {
            out.append(Date(timeIntervalSince1970: Double(stmt.columnInt64(0)) / 1000))
        }
        return out
    }

    /// Record one log row and drop rows older than two days (the longest
    /// window any rule looks at is one day).
    func recordSessionRefreshLog(peer: Data, kind: SessionRefreshLogKind, at date: Date) throws {
        let ms = date.epochMillisecondsClamped(.towardZero)
        try db.transaction { tx in
            let ins = try tx.prepare(
                "INSERT OR IGNORE INTO session_refresh_log (peer, kind, attempted_at) VALUES (?, ?, ?);"
            )
            _ = try ins.bind(peer, at: 1)
            _ = try ins.bind(kind.rawValue, at: 2)
            _ = try ins.bind(ms, at: 3)
            try ins.run()
            let del = try tx.prepare("DELETE FROM session_refresh_log WHERE attempted_at < ?;")
            _ = try del.bind(ms - 2 * 24 * 3600 * 1000, at: 1)
            try del.run()
        }
    }

    // MARK: - Settings (singleton row)

    /// Read the singleton settings row. Returns nil if no row exists
    /// (first launch, pre-migration); caller substitutes
    /// `AppState()` defaults.
    func loadSettings() throws -> AppState? {
        let stmt = try db.prepare("""
            SELECT relay_host, onboarding_completed, biometric_lock_enabled,
                   auto_lock_timeout, quicklook_preview_enabled, panic_mode_enabled,
                   qr_block_effective, qr_block_tested_os_version,
                   contacts_before_groups, in_app_haptics_enabled,
                   default_read_receipts_enabled, notifications_muted
            FROM settings WHERE id = 1;
        """)
        guard try stmt.step() else { return nil }
        let autoLock = AutoLockTimeout(rawValue: stmt.columnText(3) ?? "")
            ?? .immediately
        return AppState(
            relayHost: stmt.columnText(0) ?? AppState.defaultRelayHost,
            contacts: [],
            onboardingCompleted: stmt.columnBool(1),
            biometricLockEnabled: stmt.columnBool(2),
            autoLockTimeout: autoLock,
            // INTEGER column on disk. 0/1 are legacy Bool values
            // (`.off` / `.quickLook`); 2 = `.inlineThumbnail` (added
            // post-migration). Unknown values fall back to `.off`
            // rather than crash — strict mode is the safe default.
            attachmentPreviewMode: AttachmentPreviewMode(legacyInt: stmt.columnInt(4)),
            panicModeEnabled: stmt.columnBool(5),
            qrBlockEffective: stmt.columnOptionalInt64(6).map { $0 != 0 },
            qrBlockTestedOSVersion: stmt.columnText(7),
            groups: [],
            contactsBeforeGroups: stmt.columnBool(8),
            inAppHapticsEnabled: stmt.columnBool(9),
            defaultReadReceiptsEnabled: stmt.columnBool(10),
            notificationsMuted: stmt.columnBool(11),
            blockedIdentities: try loadBlockedIdentities(),
            duressPasscodeConfigured: try RollbackGuard.metaExists(db, Self.duressConfiguredKey),
        )
    }

    /// `meta` row that exists while a duress passcode is set (no value
    /// that matters). A row, not a column, so the schema version stays
    /// where it is; an old database simply has no row and reads as false.
    static let duressConfiguredKey = "duress_passcode_configured"

    /// Upsert the singleton settings row from a complete `AppState`.
    /// Contacts + groups + outbox are persisted via their own
    /// per-row methods, not via this call.
    func upsertSettings(_ s: AppState) throws {
        let stmt = try db.prepare("""
            INSERT INTO settings (
                id, relay_host, onboarding_completed, biometric_lock_enabled,
                auto_lock_timeout, quicklook_preview_enabled, panic_mode_enabled,
                qr_block_effective, qr_block_tested_os_version,
                contacts_before_groups, in_app_haptics_enabled,
                default_read_receipts_enabled, notifications_muted
            ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                relay_host = excluded.relay_host,
                onboarding_completed = excluded.onboarding_completed,
                biometric_lock_enabled = excluded.biometric_lock_enabled,
                auto_lock_timeout = excluded.auto_lock_timeout,
                quicklook_preview_enabled = excluded.quicklook_preview_enabled,
                panic_mode_enabled = excluded.panic_mode_enabled,
                qr_block_effective = excluded.qr_block_effective,
                qr_block_tested_os_version = excluded.qr_block_tested_os_version,
                contacts_before_groups = excluded.contacts_before_groups,
                in_app_haptics_enabled = excluded.in_app_haptics_enabled,
                default_read_receipts_enabled = excluded.default_read_receipts_enabled,
                notifications_muted = excluded.notifications_muted;
        """)
        try stmt
            .bind(s.relayHost, at: 1)
            .bind(s.onboardingCompleted, at: 2)
            .bind(s.biometricLockEnabled, at: 3)
            .bind(s.autoLockTimeout.rawValue, at: 4)
            .bind(s.attachmentPreviewMode.legacyIntValue, at: 5)
            .bind(s.panicModeEnabled, at: 6)
            .bind(s.qrBlockEffective.map { $0 ? Int(1) : Int(0) }, at: 7)
            .bind(s.qrBlockTestedOSVersion, at: 8)
            .bind(s.contactsBeforeGroups, at: 9)
            .bind(s.inAppHapticsEnabled, at: 10)
            .bind(s.defaultReadReceiptsEnabled, at: 11)
            .bind(s.notificationsMuted, at: 12)
            .run()
        if s.duressPasscodeConfigured {
            try RollbackGuard.putMeta(db, Self.duressConfiguredKey, "1")
        } else {
            try RollbackGuard.deleteMeta(db, Self.duressConfiguredKey)
        }
    }

    // MARK: - Block list (v4)

    func loadBlockedIdentities() throws -> [Data] {
        let stmt = try db.prepare("SELECT identity_pub FROM blocked_identities ORDER BY blocked_at ASC;")
        var out: [Data] = []
        while try stmt.step() {
            if let bytes = stmt.columnBlob(0) {
                out.append(bytes)
            }
        }
        return out
    }

    func upsertBlockedIdentity(_ identityPub: Data, at date: Date = Date()) throws {
        let stmt = try db.prepare("""
            INSERT INTO blocked_identities (identity_pub, blocked_at) VALUES (?, ?)
            ON CONFLICT(identity_pub) DO UPDATE SET blocked_at = excluded.blocked_at;
        """)
        try stmt.bind(identityPub, at: 1).bind(date, at: 2).run()
    }

    func removeBlockedIdentity(_ identityPub: Data) throws {
        try db.prepare("DELETE FROM blocked_identities WHERE identity_pub = ?;")
            .bindAll(identityPub).run()
    }

    // MARK: - Device store (libsignal blob)

    func loadDeviceStore() throws -> Data? {
        let stmt = try db.prepare("SELECT blob FROM device_store WHERE id = 1;")
        guard try stmt.step() else { return nil }
        return stmt.columnBlob(0)
    }

    func saveDeviceStore(_ blob: Data) throws {
        let stmt = try db.prepare("""
            INSERT INTO device_store (id, blob, updated_at) VALUES (1, ?, ?)
            ON CONFLICT(id) DO UPDATE SET blob = excluded.blob, updated_at = excluded.updated_at;
        """)
        try stmt.bind(blob, at: 1).bind(Date(), at: 2).run()
    }

    // MARK: - Contacts

    func loadContacts() throws -> [Contact] {
        let stmt = try db.prepare("""
            SELECT id, identity_pub, display_name, session_established,
                   last_message_at, last_seen_at, added_at, last_chain_served_at,
                   ttl_seconds, read_receipts_mode, peer_verify_key, last_bundle_served_at,
                   added_via, verified_at, muted_at, outbound_token_chain
            FROM contacts ORDER BY added_at ASC;
        """)
        var contacts: [Contact] = []
        while try stmt.step() {
            let idData = stmt.columnBlob(0) ?? Data()
            guard let uuid = idData.asUUID() else { continue }
            let rawSource = stmt.columnText(12) ?? ContactSource.unknown.rawValue
            let source = ContactSource(rawValue: rawSource) ?? .unknown
            let rawMode = stmt.columnText(9) ?? ReadReceiptsMode.followDefault.rawValue
            let receiptsMode = ReadReceiptsMode(rawValue: rawMode) ?? .followDefault
            var c = Contact(
                id: uuid,
                identityPub: stmt.columnBlob(1) ?? Data(),
                displayName: stmt.columnText(2) ?? "",
                sessionEstablished: stmt.columnBool(3),
                log: [],
                lastMessageAt: stmt.columnOptionalInt64(4).map { $0.dateFromEpochMs },
                lastSeenAt: stmt.columnOptionalInt64(5).map { $0.dateFromEpochMs },
                addedAt: stmt.columnInt64(6).dateFromEpochMs,
                lastChainServedAt: stmt.columnOptionalInt64(7).map { $0.dateFromEpochMs },
                ttlSeconds: UInt32(stmt.columnInt64(8)),
                readReceiptsMode: receiptsMode,
                peerVerifyKey: stmt.columnBlob(10),
                lastBundleServedAt: stmt.columnOptionalInt64(11).map { $0.dateFromEpochMs },
                addedVia: source,
                verifiedAt: stmt.columnOptionalInt64(13).map { $0.dateFromEpochMs },
                mutedAt: stmt.columnOptionalInt64(14).map { $0.dateFromEpochMs },
                outboundTokenChain: stmt.columnBlob(15).flatMap {
                    HashChainToken.decodeChain($0)
                },
            )
            c.log = try loadMessages(contactId: idData)
            c.chainRefreshServedAt = (try? loadChainRefreshServes(identity: c.identityPub)) ?? []
            contacts.append(c)
        }
        return contacts
    }

    /// Note: `added_via` is intentionally absent from the ON CONFLICT
    /// UPDATE list below. A contact's provenance is fixed the moment
    /// it first enters the database. Re-scanning the same QR or
    /// re-pasting the same URL doesn't change how it originally
    /// arrived, and silently upgrading a `pasted_text` row to
    /// `qr_scan` if the user later rescans would erase the warning
    /// state that previously informed the verification UI.
    func upsertContact(_ c: Contact) throws {
        let stmt = try db.prepare("""
            INSERT INTO contacts (
                id, identity_pub, display_name, session_established,
                last_message_at, last_seen_at, added_at,
                last_chain_served_at, ttl_seconds, read_receipts_mode,
                peer_verify_key, last_bundle_served_at,
                added_via, verified_at, muted_at, outbound_token_chain
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                identity_pub = excluded.identity_pub,
                display_name = excluded.display_name,
                session_established = excluded.session_established,
                last_message_at = excluded.last_message_at,
                last_seen_at = excluded.last_seen_at,
                last_chain_served_at = excluded.last_chain_served_at,
                ttl_seconds = excluded.ttl_seconds,
                read_receipts_mode = excluded.read_receipts_mode,
                peer_verify_key = excluded.peer_verify_key,
                last_bundle_served_at = excluded.last_bundle_served_at,
                verified_at = excluded.verified_at,
                muted_at = excluded.muted_at,
                outbound_token_chain = excluded.outbound_token_chain;
        """)
        try stmt
            .bind(c.id.data, at: 1)
            .bind(c.identityPub, at: 2)
            .bind(c.displayName, at: 3)
            .bind(c.sessionEstablished, at: 4)
            .bind(c.lastMessageAt, at: 5)
            .bind(c.lastSeenAt, at: 6)
            .bind(c.addedAt, at: 7)
            .bind(c.lastChainServedAt, at: 8)
            .bind(Int(c.ttlSeconds), at: 9)
            .bind(c.readReceiptsMode.rawValue, at: 10)
            .bind(c.peerVerifyKey, at: 11)
            .bind(c.lastBundleServedAt, at: 12)
            .bind(c.addedVia.rawValue, at: 13)
            .bind(c.verifiedAt, at: 14)
            .bind(c.mutedAt, at: 15)
            .bind(c.outboundTokenChain.map { HashChainToken.encodeChain($0) }, at: 16)
            .run()
        try saveChainRefreshServes(identity: c.identityPub, times: c.chainRefreshServedAt)
    }

    func deleteContact(id: UUID) throws {
        // The refresh history is keyed by identity, so read it off the row before the row goes: a contact added again later
        // is a new relationship and starts with an empty history.
        let who = try db.prepare("SELECT identity_pub FROM contacts WHERE id = ?;").bindAll(id.data)
        let identity = try who.step() ? who.columnBlob(0) : nil
        _ = try who.reset()
        try db.prepare("DELETE FROM contacts WHERE id = ?;")
            .bindAll(id.data).run()
        if let identity { try deleteChainRefreshServes(identity: identity) }
    }


    // MARK: - Messages (1:1 + group, polymorphic owner)

    private func loadMessages(contactId: Data) throws -> [PersistedMessage] {
        try loadMessagesWhere(filter: "contact_id = ?", arg: contactId)
    }

    private func loadMessages(groupId: Data) throws -> [PersistedMessage] {
        try loadMessagesWhere(filter: "group_id = ?", arg: groupId)
    }

    private func loadMessagesWhere(filter: String, arg: Data) throws -> [PersistedMessage] {
        let reactionsByMessage = try loadReactions(filter: filter, arg: arg)
        let stmt = try db.prepare("""
            SELECT id, side, text, kind, bytes, timestamp, message_id, read_at,
                   sender_peer_id, group_message_id,
                   attachment_id, attachment_filename, attachment_byte_size,
                   attachment_mime, attachment_tier, attachment_sandbox_path,
                   attachment_is_inbound,
                   reply_to, edited_at, deleted_at, ref_id
            FROM messages WHERE \(filter) ORDER BY timestamp ASC, id ASC;
        """)
        try stmt.bindAll(arg)
        var out: [PersistedMessage] = []
        while try stmt.step() {
            let idData = stmt.columnBlob(0) ?? Data()
            guard let uuid = idData.asUUID() else { continue }
            let side = ChatBubbleSide(rawValue: stmt.columnText(1) ?? "") ?? .me
            let kind = ChatMessageKind(rawValue: stmt.columnText(3) ?? "") ?? .whisper
            var attachment: AttachmentInfo?
            if !stmt.columnIsNull(10), let aid = stmt.columnBlob(10) {
                // `.textFamily` is the most innocuous fallback if a
                // tier round-trip ever fails (e.g. a new enum case
                // was rolled back). We log the degradation so it
                // isn't silent, but we keep the message visible to
                // the user — a missing tier is much less bad than a
                // missing chat row. The raw value is `.private`
                // because a corrupt-row scenario could land
                // attacker-controlled bytes in this column.
                let tierRaw = stmt.columnText(14) ?? ""
                let tier = AttachmentTier(rawValue: tierRaw) ?? {
                    storageLog.error("unknown attachment tier '\(tierRaw, privacy: .private)', falling back to textFamily")
                    return .textFamily
                }()
                attachment = AttachmentInfo(
                    attachmentId: aid,
                    filename: stmt.columnText(11) ?? "",
                    byteSize: UInt64(stmt.columnInt64(12)),
                    mime: stmt.columnText(13) ?? "",
                    tier: tier,
                    sandboxRelativePath: stmt.columnText(15),
                    isInbound: stmt.columnBool(16),
                )
            }
            var row = PersistedMessage(
                id: uuid,
                side: side,
                text: stmt.columnText(2) ?? "",
                kind: kind,
                bytes: stmt.columnInt(4),
                timestamp: stmt.columnInt64(5).dateFromEpochMs,
                messageId: stmt.columnBlob(6),
                readAt: stmt.columnOptionalInt64(7).map { $0.dateFromEpochMs },
                attachment: attachment,
                senderPeerId: stmt.columnBlob(8),
                groupMessageId: stmt.columnBlob(9),
                replyTo: stmt.columnBlob(17),
                refId: stmt.columnBlob(20),
            )
            row.editedAt = stmt.columnOptionalInt64(18).map { $0.dateFromEpochMs }
            row.deletedAt = stmt.columnOptionalInt64(19).map { $0.dateFromEpochMs }
            row.reactions = reactionsByMessage[uuid] ?? []
            out.append(row)
        }
        return out
    }

    private func loadReactions(filter: String, arg: Data) throws -> [UUID: [MessageReaction]] {
        let stmt = try db.prepare("""
            SELECT r.message_id, r.reactor, r.emoji, r.reacted_at
            FROM message_reactions r JOIN messages m ON m.id = r.message_id
            WHERE m.\(filter) ORDER BY r.reacted_at ASC;
        """)
        try stmt.bindAll(arg)
        var out: [UUID: [MessageReaction]] = [:]
        while try stmt.step() {
            guard let uuid = stmt.columnBlob(0)?.asUUID() else { continue }
            out[uuid, default: []].append(MessageReaction(
                reactor: stmt.columnBlob(1) ?? Data(),
                emoji: stmt.columnText(2) ?? "",
                at: stmt.columnInt64(3).dateFromEpochMs,
            ))
        }
        return out
    }

    /// Replace every stored reaction of one message row.
    func setReactions(messageRowId: UUID, _ reactions: [MessageReaction]) throws {
        try db.transaction { tx in
            try tx.prepare("DELETE FROM message_reactions WHERE message_id = ?;")
                .bindAll(messageRowId.data).run()
            for r in reactions {
                try tx.prepare("""
                    INSERT OR REPLACE INTO message_reactions (message_id, reactor, emoji, reacted_at)
                    VALUES (?, ?, ?, ?);
                """)
                .bind(messageRowId.data, at: 1)
                .bind(r.reactor, at: 2)
                .bind(r.emoji, at: 3)
                .bind(r.at, at: 4)
                .run()
            }
        }
    }

    /// Update a message row and replace its reactions in ONE transaction,
    /// so a delete for everyone can never leave the tombstone and the old
    /// reactions on disk at the same time (or the reverse).
    func updateMessageAndReactions(contactId: UUID?, groupId: Data?, _ m: PersistedMessage) throws {
        try db.transaction { _ in
            if let contactId {
                try upsertMessage(m, owner: .contact(contactId))
            } else if let groupId {
                try upsertMessage(m, owner: .group(groupId))
            }
            try setReactions(messageRowId: m.id, m.reactions)
        }
    }

    /// Delete one message row and its reactions.
    func deleteMessage(id: UUID) throws {
        try db.transaction { tx in
            try tx.prepare("DELETE FROM message_reactions WHERE message_id = ?;")
                .bindAll(id.data).run()
            try tx.prepare("DELETE FROM messages WHERE id = ?;")
                .bindAll(id.data).run()
        }
    }

    // MARK: - Action ledger (tombstones and pending actions)

    func loadActionLedger() throws -> MessageActionLedger {
        var tombstones: [MessageActionLedger.Tombstone] = []
        let t = try db.prepare("SELECT scope, ref, author, expires_at FROM action_tombstones;")
        while try t.step() {
            tombstones.append(.init(
                scope: t.columnBlob(0) ?? Data(), ref: t.columnBlob(1) ?? Data(),
                author: t.columnBlob(2) ?? Data(), expiresAt: t.columnInt64(3).dateFromEpochMs,
            ))
        }
        var pending: [MessageActionLedger.Pending] = []
        let p = try db.prepare("SELECT scope, target, author, kind, text, sent_at, expires_at FROM action_pending;")
        while try p.step() {
            guard let kind = MessageActionLedger.Pending.Kind(rawValue: p.columnInt(3)) else { continue }
            pending.append(.init(
                scope: p.columnBlob(0) ?? Data(), target: p.columnBlob(1) ?? Data(),
                author: p.columnBlob(2) ?? Data(), kind: kind, text: p.columnText(4),
                sentAt: p.columnInt64(5).dateFromEpochMs, expiresAt: p.columnInt64(6).dateFromEpochMs,
            ))
        }
        return MessageActionLedger(tombstones: tombstones, pending: pending)
    }

    /// Replace both ledger tables with `ledger` (both are small and
    /// bounded, see `MessageActionLedger`).
    func saveActionLedger(_ ledger: MessageActionLedger) throws {
        try db.transaction { tx in
            try tx.execute("DELETE FROM action_tombstones;")
            try tx.execute("DELETE FROM action_pending;")
            for t in ledger.tombstones {
                try tx.prepare("INSERT OR REPLACE INTO action_tombstones (scope, ref, author, expires_at) VALUES (?, ?, ?, ?);")
                    .bindAll(t.scope, t.ref, t.author, t.expiresAt).run()
            }
            for p in ledger.pending {
                try tx.prepare("""
                    INSERT OR REPLACE INTO action_pending (scope, target, author, kind, text, sent_at, expires_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?);
                """)
                .bind(p.scope, at: 1).bind(p.target, at: 2).bind(p.author, at: 3)
                .bind(p.kind.rawValue, at: 4).bind(p.text, at: 5)
                .bind(p.sentAt, at: 6).bind(p.expiresAt, at: 7)
                .run()
            }
        }
    }

    private enum MessageOwner {
        case contact(UUID)
        case group(Data)
    }

    private func upsertMessage(_ m: PersistedMessage, owner: MessageOwner) throws {
        let stmt = try db.prepare("""
            INSERT INTO messages (
                id, contact_id, group_id, side, text, kind, bytes, timestamp,
                message_id, read_at, sender_peer_id, group_message_id,
                attachment_id, attachment_filename, attachment_byte_size,
                attachment_mime, attachment_tier, attachment_sandbox_path,
                attachment_is_inbound, reply_to, edited_at, deleted_at, ref_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                side = excluded.side,
                text = excluded.text,
                kind = excluded.kind,
                bytes = excluded.bytes,
                timestamp = excluded.timestamp,
                message_id = excluded.message_id,
                read_at = excluded.read_at,
                sender_peer_id = excluded.sender_peer_id,
                group_message_id = excluded.group_message_id,
                attachment_id = excluded.attachment_id,
                attachment_filename = excluded.attachment_filename,
                attachment_byte_size = excluded.attachment_byte_size,
                attachment_mime = excluded.attachment_mime,
                attachment_tier = excluded.attachment_tier,
                attachment_sandbox_path = excluded.attachment_sandbox_path,
                attachment_is_inbound = excluded.attachment_is_inbound,
                reply_to = excluded.reply_to,
                edited_at = excluded.edited_at,
                deleted_at = excluded.deleted_at,
                ref_id = excluded.ref_id;
        """)
        let (contactId, groupId): (Data?, Data?) = {
            switch owner {
            case .contact(let uuid): return (uuid.data, nil)
            case .group(let gid):    return (nil, gid)
            }
        }()
        try stmt
            .bind(m.id.data, at: 1)
            .bind(contactId, at: 2)
            .bind(groupId, at: 3)
            .bind(m.side.rawValue, at: 4)
            .bind(m.text, at: 5)
            .bind(m.kind.rawValue, at: 6)
            .bind(m.bytes, at: 7)
            .bind(m.timestamp, at: 8)
            .bind(m.messageId, at: 9)
            .bind(m.readAt, at: 10)
            .bind(m.senderPeerId, at: 11)
            .bind(m.groupMessageId, at: 12)
            .bind(m.attachment?.attachmentId, at: 13)
            .bind(m.attachment?.filename, at: 14)
            .bind(m.attachment.map { Int64($0.byteSize) }, at: 15)
            .bind(m.attachment?.mime, at: 16)
            .bind(m.attachment?.tier.rawValue, at: 17)
            .bind(m.attachment?.sandboxRelativePath, at: 18)
            .bind(m.attachment?.isInbound, at: 19)
            .bind(m.replyTo, at: 20)
            .bind(m.editedAt, at: 21)
            .bind(m.deletedAt, at: 22)
            .bind(m.refId, at: 23)
            .run()
    }

    func appendContactMessage(contactId: UUID, _ m: PersistedMessage) throws {
        try upsertMessage(m, owner: .contact(contactId))
    }

    func updateContactMessage(contactId: UUID, _ m: PersistedMessage) throws {
        try upsertMessage(m, owner: .contact(contactId))
    }

    func deleteAllContactMessages(contactId: UUID) throws {
        try db.prepare("DELETE FROM messages WHERE contact_id = ?;")
            .bindAll(contactId.data).run()
    }

    func appendGroupMessage(groupId: Data, _ m: PersistedMessage) throws {
        try upsertMessage(m, owner: .group(groupId))
    }

    func updateGroupMessage(groupId: Data, _ m: PersistedMessage) throws {
        try upsertMessage(m, owner: .group(groupId))
    }

    func deleteAllGroupMessages(groupId: Data) throws {
        try db.prepare("DELETE FROM messages WHERE group_id = ?;")
            .bindAll(groupId).run()
    }

    // MARK: - Groups

    func loadGroups() throws -> [ChatGroup] {
        let stmt = try db.prepare("""
            SELECT id, display_name, created_at, current_epoch, last_op_digest,
                   last_seen_at, last_message_at, my_current_distribution_id,
                   sent_since_rotation, last_rotated_at, my_skdm_recipients,
                   pending_invitation
            FROM groups ORDER BY created_at ASC;
        """)
        var groups: [ChatGroup] = []
        while try stmt.step() {
            let gid = stmt.columnBlob(0) ?? Data()
            let members = try loadGroupMembers(groupId: gid)
            let pending = try loadGroupPendingOps(groupId: gid)
            let digests = try loadGroupOpDigests(groupId: gid)
            let log = try loadMessages(groupId: gid)
            let myDist = stmt.columnBlob(7).flatMap { $0.asUUID() }
            let memberDistMap = Dictionary(uniqueKeysWithValues: members.compactMap {
                (loaded) -> (Data, UUID)? in
                guard let d = loaded.distributionId else { return nil }
                return (loaded.peerId.peerId, d)
            })
            let (skdmRecips, isPQ) = unpackGroupRecipients(stmt.columnBlob(10) ?? Data())
            let deviceChains = try loadGroupDeviceChains(groupId: gid)

            groups.append(ChatGroup(
                id: gid,
                displayName: stmt.columnText(1) ?? "",
                members: members.map { $0.member },
                createdAt: stmt.columnInt64(2).dateFromEpochMs,
                currentEpoch: UInt64(bitPattern: stmt.columnInt64(3)),
                lastOpDigest: stmt.columnBlob(4) ?? Data(),
                pendingOps: pending,
                log: log,
                lastSeenAt: stmt.columnOptionalInt64(5).map { $0.dateFromEpochMs },
                lastMessageAt: stmt.columnOptionalInt64(6).map { $0.dateFromEpochMs },
                myCurrentDistributionId: myDist,
                memberDistributionIds: memberDistMap,
                sentSinceRotation: UInt32(stmt.columnInt64(8)),
                lastRotatedAt: stmt.columnInt64(9).dateFromEpochMs,
                mySkdmRecipients: skdmRecips,
                recentOpDigests: digests,
                pendingInvitation: stmt.columnBool(11),
                deviceDistributionIds: deviceChains,
                pq: isPQ,
            ))
        }
        return groups
    }

    func upsertGroup(_ g: ChatGroup) throws {
        try db.transaction { tx in
            try Self.upsertGroupRow(g, on: tx)
            try Self.replaceGroupMembers(g, on: tx)
            try Self.replaceGroupDeviceChains(g, on: tx)
        }
    }

    private static func upsertGroupRow(_ g: ChatGroup, on tx: Database) throws {
        let stmt = try tx.prepare("""
            INSERT INTO groups (
                id, display_name, created_at, current_epoch, last_op_digest,
                last_seen_at, last_message_at, my_current_distribution_id,
                sent_since_rotation, last_rotated_at, my_skdm_recipients,
                pending_invitation
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                display_name = excluded.display_name,
                current_epoch = excluded.current_epoch,
                last_op_digest = excluded.last_op_digest,
                last_seen_at = excluded.last_seen_at,
                last_message_at = excluded.last_message_at,
                my_current_distribution_id = excluded.my_current_distribution_id,
                sent_since_rotation = excluded.sent_since_rotation,
                last_rotated_at = excluded.last_rotated_at,
                my_skdm_recipients = excluded.my_skdm_recipients,
                pending_invitation = excluded.pending_invitation;
        """)
        try stmt
            .bind(g.id, at: 1)
            .bind(g.displayName, at: 2)
            .bind(g.createdAt, at: 3)
            .bind(Int64(bitPattern: g.currentEpoch), at: 4)
            .bind(g.lastOpDigest, at: 5)
            .bind(g.lastSeenAt, at: 6)
            .bind(g.lastMessageAt, at: 7)
            .bind(g.myCurrentDistributionId.map { $0.data }, at: 8)
            .bind(Int(g.sentSinceRotation), at: 9)
            .bind(g.lastRotatedAt, at: 10)
            .bind(packGroupRecipients(g), at: 11)
            .bind(g.pendingInvitation, at: 12)
            .run()
    }

    func deleteGroup(id: Data) throws {
        try db.prepare("DELETE FROM groups WHERE id = ?;").bindAll(id).run()
    }

    // MARK: - Group members

    private struct LoadedMember {
        let peerId: PeerIdBox
        let member: GroupMember
        let distributionId: UUID?
    }
    private struct PeerIdBox: Hashable {
        let peerId: Data
    }

    private func loadGroupMembers(groupId: Data) throws -> [LoadedMember] {
        let stmt = try db.prepare("""
            SELECT peer_id, display_name, role, joined_at_epoch, status,
                   added_by, current_distribution_id
            FROM group_members WHERE group_id = ?
            ORDER BY joined_at_epoch ASC, peer_id ASC;
        """)
        try stmt.bindAll(groupId)
        var out: [LoadedMember] = []
        while try stmt.step() {
            let peer = stmt.columnBlob(0) ?? Data()
            let role = GroupRole(rawValue: stmt.columnText(2) ?? "") ?? .member
            let status = MemberStatus(rawValue: stmt.columnText(4) ?? "") ?? .active
            let member = GroupMember(
                peerId: peer,
                displayName: stmt.columnText(1) ?? "",
                role: role,
                joinedAtEpoch: UInt64(bitPattern: stmt.columnInt64(3)),
                status: status,
                addedBy: stmt.columnBlob(5),
            )
            let dist = stmt.columnBlob(6).flatMap { $0.asUUID() }
            out.append(LoadedMember(peerId: PeerIdBox(peerId: peer), member: member, distributionId: dist))
        }
        return out
    }

    private static func replaceGroupMembers(_ g: ChatGroup, on tx: Database) throws {
        // Membership churn is rare relative to message volume — a
        // whole-list rewrite is correct and simpler than per-member
        // diff. Wrapped in the caller's transaction.
        try tx.prepare("DELETE FROM group_members WHERE group_id = ?;")
            .bindAll(g.id).run()
        let ins = try tx.prepare("""
            INSERT INTO group_members (
                group_id, peer_id, display_name, role, joined_at_epoch,
                status, added_by, current_distribution_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
        """)
        for member in g.members {
            try ins
                .bind(g.id, at: 1)
                .bind(member.peerId, at: 2)
                .bind(member.displayName, at: 3)
                .bind(member.role.rawValue, at: 4)
                .bind(Int64(bitPattern: member.joinedAtEpoch), at: 5)
                .bind(member.status.rawValue, at: 6)
                .bind(member.addedBy, at: 7)
                .bind(g.memberDistributionIds[member.peerId].map { $0.data }, at: 8)
                .run()
        }
    }

    // MARK: - Group device chains

    private func loadGroupDeviceChains(groupId: Data) throws -> [Data: [UInt8: UUID]] {
        let stmt = try db.prepare("SELECT peer_id, device, distribution_id FROM group_device_chains WHERE group_id = ?;")
        try stmt.bindAll(groupId)
        var out: [Data: [UInt8: UUID]] = [:]
        while try stmt.step() {
            guard let peer = stmt.columnBlob(0), let device = UInt8(exactly: stmt.columnInt64(1)),
                  let dist = stmt.columnBlob(2).flatMap({ $0.asUUID() }) else { continue }
            out[peer, default: [:]][device] = dist
        }
        return out
    }

    private static func replaceGroupDeviceChains(_ g: ChatGroup, on tx: Database) throws {
        try tx.prepare("DELETE FROM group_device_chains WHERE group_id = ?;").bindAll(g.id).run()
        let ins = try tx.prepare("INSERT INTO group_device_chains (group_id, peer_id, device, distribution_id) VALUES (?, ?, ?, ?);")
        for (peer, perDevice) in g.deviceDistributionIds {
            for (device, dist) in perDevice where (2...5).contains(device) {
                try ins.bind(g.id, at: 1).bind(peer, at: 2).bind(Int(device), at: 3).bind(dist.data, at: 4).run()
            }
        }
    }

    // MARK: - Group pending ops

    private func loadGroupPendingOps(groupId: Data) throws -> [Data] {
        let stmt = try db.prepare("""
            SELECT op_bytes FROM group_pending_ops WHERE group_id = ?
            ORDER BY received_at ASC;
        """)
        try stmt.bindAll(groupId)
        var ops: [Data] = []
        while try stmt.step() {
            if let op = stmt.columnBlob(0) { ops.append(op) }
        }
        return ops
    }

    // MARK: - Group op digests

    private func loadGroupOpDigests(groupId: Data) throws -> [String: Data] {
        let stmt = try db.prepare("""
            SELECT epoch, digest FROM group_op_digests WHERE group_id = ?;
        """)
        try stmt.bindAll(groupId)
        var out: [String: Data] = [:]
        while try stmt.step() {
            let epoch = UInt64(bitPattern: stmt.columnInt64(0))
            if let digest = stmt.columnBlob(1) {
                out[String(epoch)] = digest
            }
        }
        return out
    }

    // MARK: - Outbox

    func loadOutbox() throws -> OutboxStore {
        let stmt = try db.prepare("""
            SELECT message_id, recipient_peer_id, sealed_ciphertext, token,
                   ttl, sent_at, retries, delivered_at, failed_at, relayed_at,
                   attachment_id, chunk_index, chunk_count, group_message_id, read_at,
                   recipient_device, companions
            FROM outbox ORDER BY sent_at ASC;
        """)
        var store = OutboxStore()
        while try stmt.step() {
            let mid = stmt.columnBlob(0) ?? Data()
            let entry = OutboxEntry(
                messageId: mid,
                recipientPeerId: stmt.columnBlob(1) ?? Data(),
                sealedCiphertext: stmt.columnBlob(2) ?? Data(),
                token: stmt.columnBlob(3) ?? Data(),
                ttl: TimeInterval(stmt.columnInt64(4)),
                sentAt: stmt.columnInt64(5).dateFromEpochMs,
                retries: stmt.columnInt(6),
                deliveredAt: stmt.columnOptionalInt64(7).map { $0.dateFromEpochMs },
                failedAt: stmt.columnOptionalInt64(8).map { $0.dateFromEpochMs },
                relayedAt: stmt.columnOptionalInt64(9).map { $0.dateFromEpochMs },
                attachmentId: stmt.columnBlob(10),
                chunkIndex: stmt.columnOptionalInt64(11).map { UInt32($0) },
                chunkCount: stmt.columnOptionalInt64(12).map { UInt32($0) },
                groupMessageId: stmt.columnBlob(13),
                readAt: stmt.columnOptionalInt64(14).map { $0.dateFromEpochMs },
                recipientDevice: stmt.columnOptionalInt64(15).flatMap { UInt8(exactly: $0) },
                companions: OutboxCompanion.decodeList(stmt.columnBlob(16)),
            )
            store.entries[mid] = entry
        }
        return store
    }

    /// Convenience passthrough to `Database.transaction` so the
    /// Storage facade can wrap batched per-row writes (notably the
    /// group fan-out path) in a single fsync round-trip without
    /// reaching past the SQLiteStorage abstraction. Nestable: a
    /// nested call inside an existing transaction is a no-op
    /// passthrough (see `Database.transaction`).
    @discardableResult
    func transaction<T>(_ body: (Database) throws -> T) throws -> T {
        try db.transaction(body)
    }

    func upsertOutboxEntry(_ e: OutboxEntry) throws {
        let stmt = try db.prepare("""
            INSERT INTO outbox (
                message_id, recipient_peer_id, sealed_ciphertext, token,
                ttl, sent_at, retries, delivered_at, failed_at, relayed_at,
                attachment_id, chunk_index, chunk_count, group_message_id, read_at,
                recipient_device, companions
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(message_id) DO UPDATE SET
                recipient_peer_id = excluded.recipient_peer_id,
                sealed_ciphertext = excluded.sealed_ciphertext,
                token = excluded.token,
                ttl = excluded.ttl,
                sent_at = excluded.sent_at,
                retries = excluded.retries,
                delivered_at = excluded.delivered_at,
                failed_at = excluded.failed_at,
                relayed_at = excluded.relayed_at,
                attachment_id = excluded.attachment_id,
                chunk_index = excluded.chunk_index,
                chunk_count = excluded.chunk_count,
                group_message_id = excluded.group_message_id,
                read_at = excluded.read_at,
                recipient_device = excluded.recipient_device,
                companions = excluded.companions;
        """)
        try stmt
            .bind(e.messageId, at: 1)
            .bind(e.recipientPeerId, at: 2)
            .bind(e.sealedCiphertext, at: 3)
            .bind(e.token, at: 4)
            .bind(Int64(e.ttl), at: 5)
            .bind(e.sentAt, at: 6)
            .bind(e.retries, at: 7)
            .bind(e.deliveredAt, at: 8)
            .bind(e.failedAt, at: 9)
            .bind(e.relayedAt, at: 10)
            .bind(e.attachmentId, at: 11)
            .bind(e.chunkIndex.map { Int($0) }, at: 12)
            .bind(e.chunkCount.map { Int($0) }, at: 13)
            .bind(e.groupMessageId, at: 14)
            .bind(e.readAt, at: 15)
            .bind(e.recipientDevice.map { Int($0) }, at: 16)
            .bind(OutboxCompanion.encodeList(e.companions), at: 17)
            .run()
    }

    func deleteOutboxEntry(messageId: Data) throws {
        try db.prepare("DELETE FROM outbox WHERE message_id = ?;")
            .bindAll(messageId).run()
    }

    func clearOutbox() throws {
        try db.execute("DELETE FROM outbox;")
    }

    // MARK: - Helpers

    /// Concat a set of 33-byte peer ids into one BLOB (group's
    /// `mySkdmRecipients` column). Order is sorted-by-bytes for
    /// reproducibility.
    private static func pack33ByteSet(_ set: Set<Data>) -> Data {
        let sorted = set.sorted { a, b in
            for (l, r) in zip(a, b) {
                if l != r { return l < r }
            }
            return a.count < b.count
        }
        var packed = Data()
        for d in sorted { packed.append(d) }
        return packed
    }

    /// The recipients column of a group: the packed recipients, then one marker byte (3) for a group on version 3 (docs/PROTOCOL.md
    /// 13.10). The schema has no column for the version and a new migration would have to be made in the history Swift and Rust
    /// share; a version 2 group is written exactly as before. `storage-core/src/repo.rs` writes and reads the same byte.
    private static let pqGroupMarker: UInt8 = 3

    private static func packGroupRecipients(_ g: ChatGroup) -> Data {
        var packed = pack33ByteSet(g.mySkdmRecipients)
        if g.pq { packed.append(pqGroupMarker) }
        return packed
    }

    private func unpackGroupRecipients(_ blob: Data) -> (Set<Data>, Bool) {
        if let last = blob.last, last == Self.pqGroupMarker, (blob.count - 1) % 33 == 0 {
            return (unpack33ByteSet(Data(blob.dropLast())), true)
        }
        return (unpack33ByteSet(blob), false)
    }

    /// Inverse of `pack33ByteSet`. Each entry is 33 bytes.
    private func unpack33ByteSet(_ blob: Data) -> Set<Data> {
        guard blob.count % 33 == 0 else { return [] }
        var out: Set<Data> = []
        var idx = blob.startIndex
        while idx < blob.endIndex {
            let next = idx + 33
            out.insert(blob.subdata(in: idx..<next))
            idx = next
        }
        return out
    }
}

// MARK: - UUID / Int64 conversions

private extension UUID {
    /// 16-byte representation, matching what's stored in the
    /// `contacts.id` / `messages.id` BLOB columns. Equivalent to
    /// `withUnsafeBytes(of: self.uuid) { Data($0) }`.
    var data: Data {
        withUnsafePointer(to: self.uuid) { ptr in
            Data(bytes: ptr, count: 16)
        }
    }
}

private extension Data {
    func asUUID() -> UUID? {
        guard count == 16 else { return nil }
        return withUnsafeBytes { ptr in
            guard let base = ptr.baseAddress else { return nil }
            return UUID(uuid: base.load(as: uuid_t.self))
        }
    }
}

extension Int64 {
    var dateFromEpochMs: Date { Date(timeIntervalSince1970: Double(self) / 1000.0) }
}
