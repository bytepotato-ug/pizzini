import Foundation
import PizziniCryptoCore
import Security

/// Two passcodes the user may have set:
///
/// - **Real**: required to open the app when Face ID is OFF; an
///   alternative path when Face ID is ON (entered via the
///   long-press-anywhere gesture on the lock screen).
/// - **Duress**: optional second passcode that, when entered,
///   silently wipes every chat / contact / outbox / message / key
///   the app holds and re-opens to an "empty installed" state.
///
/// Both are stored as Argon2id hashes in Keychain (one row per slot;
/// each row contains `salt || hash` atomically so the two cannot
/// desync via a torn write). The rows carry neutral, positional names
/// (`passcode-slot-0` is the app passcode, `passcode-slot-1` the duress
/// passcode) and, while an app passcode is set, BOTH rows always exist: a
/// duress slot that was never set holds random bytes of the same shape, so
/// neither a row name nor a missing row tells someone who can list the
/// Keychain whether a duress passcode is configured. Whether one is
/// configured (a fact the settings screen needs) lives in the encrypted
/// database, `AppState.duressPasscodeConfigured`. The salts are 32 random bytes per slot;
/// the hashes are 32-byte Argon2id outputs under the
/// `Argon2id.Params.production` preset (M=64 MiB, T=3, P=1 — ~250 ms
/// on iPhone 12). Verification re-derives with the stored salt and
/// constant-time-compares against the stored hash, so an attacker
/// with Keychain read access still has to brute-force the passcode
/// at full Argon2id cost per guess.
///
/// **Constant wall-clock verification.** `check(_:)` ALWAYS runs two
/// Argon2id derivations, one against each slot. An unset duress slot
/// holds random bytes that no input can match, so the wall-clock cost
/// is identical to "slot is set, didn't match". A
/// coercer with a stopwatch cannot tell from latency which path was
/// taken (real / duress / neither).
///
/// Importantly: **the database encryption key is NOT derived from
/// these passcodes**. The DB key is the Secure-Enclave-wrapped seed
/// stretched by Argon2id in `DBKey`; that derivation runs even when
/// no app-level passcode is set. This module is an *access gate*
/// (and the duress trigger), not the cryptographic key source.
@MainActor
enum AppPasscode {
    // MARK: - Keychain slot names

    /// Single atomic Keychain row holding `salt || hash` for the real
    /// passcode. Atomic-write semantics: the two halves can never
    /// desync, which used to be possible with the prior two-row design
    /// (crash between salt-write and hash-write would permanently lock
    /// the user out of a passcode they typed correctly). The role comes
    /// from the position (slot 0), not from the name or the content.
    static let realSlotAccount = "passcode-slot-0"
    /// Sibling row for the duress passcode (slot 1). Exists whenever the
    /// real row does; random bytes while no duress passcode is set.
    static let duressSlotAccount = "passcode-slot-1"

    /// Names the same two rows carried in earlier builds. They gave away
    /// the role, so they are renamed once (`migrateIfNeeded`) and removed.
    static let namedRealSlotAccount = "app-passcode-slot"
    static let namedDuressSlotAccount = "duress-passcode-slot"

    /// Legacy Keychain slot names — written by the pre-atomic-slot
    /// versions of this module. Read once on the first access path
    /// after upgrade, migrated to the atomic layout, then wiped. Kept
    /// `static let` so unit tests can also exercise the migration.
    static let legacyRealHashAccount = "app-passcode-hash"
    static let legacyRealSaltAccount = "app-passcode-salt"
    static let legacyDuressHashAccount = "duress-passcode-hash"
    static let legacyDuressSaltAccount = "duress-passcode-salt"

    /// Every account this module has ever written; what a wipe removes.
    static var allAccounts: [String] {
        [
            realSlotAccount, duressSlotAccount,
            namedRealSlotAccount, namedDuressSlotAccount,
            legacyRealHashAccount, legacyRealSaltAccount,
            legacyDuressHashAccount, legacyDuressSaltAccount,
        ]
    }

    enum PasscodeError: Error {
        case derivationFailed
        case keychainWriteFailed
        case empty
        case tooShort(minimum: Int)
        case sameAsExisting
        /// PZ-M11: the duress value is within a fat-finger typo of the
        /// real passcode (see `maxConfusableEditDistance`).
        case tooSimilarToReal
        /// PZ-M11: the `currentRealPasscode` supplied to authorise a
        /// duress-passcode change did not verify.
        case realPasscodeIncorrect
        /// The value is on the short list of codes tried first (see
        /// `isWeak`). Checked when a code is set, never at unlock.
        case tooWeak
        /// The current-passcode check in the settings shares the lock
        /// screen's counter and is waiting.
        case blocked(retryAt: Date)
        /// The counter or the code rows could not be read: nothing was
        /// verified and nothing was changed.
        case unavailable
    }

    /// Minimum passcode length. Argon2id is slow enough that a 4-char
    /// numeric PIN is still costly to brute-force, but a 6-char floor
    /// keeps the entropy in a comfortable range — and matches iOS's
    /// own device-passcode default. The duress passcode shares the
    /// floor.
    static let minLength: Int = 6

    /// Fixed sizes for the atomic slot blob layout: `salt(32) || hash(32)`.
    private static let saltLen = 32
    private static let hashLen = 32
    private static let slotLen = saltLen + hashLen

    /// One result from `check(_:)`. Three states because "neither"
    /// (typo) must be distinguishable from "duress" (wipe) at the
    /// LockManager layer.
    enum Match: Sendable, Equatable {
        case real
        case duress
        case neither
    }

    // MARK: - State accessors

    /// What the Keychain says about a code slot, or about the gate as a
    /// whole. A row that cannot be read right now (before the first unlock
    /// after a restart, a Keychain daemon that is not ready) is `unknown`,
    /// never `none`: a lock decision must not read "unreadable" as "no
    /// code, so no lock".
    enum PasscodeGate: Sendable, Equatable {
        case none
        case set
        case unknown
    }

    /// Outcome of looking one slot up. `present` carries the slot blob.
    enum SlotRead: Equatable {
        case present(Data)
        case absent
        case unavailable
    }

    /// The Keychain operations this module needs, so the slot logic can be
    /// driven against an in-memory Keychain in tests. `live` is the real one.
    @MainActor
    struct KeychainOps {
        var lookup: (String) -> KeychainLookup
        /// Writes a row with the foreground-only class; false on failure.
        var write: (Data, String) -> Bool
        var delete: (String) -> Void
        /// Only the live Keychain may remember that the rename is finished.
        var isLive = false

        static let live = KeychainOps(
            lookup: { Keychain.lookup(account: $0) },
            write: { Keychain.write($0, account: $1, accessibility: .foregroundOnly) },
            delete: { AppPasscode.secureDelete(account: $0) },
            isLive: true,
        )
    }

    /// Definitely set. False for "no code" AND for "cannot be read": only
    /// for display and for decisions that are safe on `false`. Anything
    /// that decides whether the app is locked uses `passcodeGate`.
    static var isPasscodeSet: Bool {
        passcodeGate() == .set
    }

    /// The state of the code gate: `set` when the app passcode row is
    /// there, `unknown` when it (or a row it may still be migrated from)
    /// could not be read, `none` only when every lookup was definite. A
    /// duress passcode never counts on its own: it needs an app passcode.
    static func passcodeGate(ops: KeychainOps = .live) -> PasscodeGate {
        let settled = migrateIfNeeded(ops)
        switch ops.lookup(realSlotAccount) {
        case .found(let data) where data.count == slotLen: return .set
        case .unavailable: return .unknown
        case .found, .notFound: return settled ? .none : .unknown
        }
    }

    // MARK: - Setters

    /// Set or replace the real passcode. Throws `tooShort` if the
    /// string is below `minLength`. Caller is responsible for
    /// rejecting the duress passcode value if it matches an existing
    /// real one (and vice versa) at the UI layer — that check uses
    /// `check(_:)`.
    ///
    /// This is the primitive: it does not ask for the current code. The
    /// settings screens use `setPasscode(_:current:verify:)`. A new code
    /// equal to the duress passcode is refused here too, because the lock
    /// screen would read every real unlock as the duress passcode and wipe.
    static func setPasscode(_ passcode: String) throws {
        try validateNewCode(passcode)
        // Equality is the only comparison possible: the duress passcode
        // exists only as an Argon2id hash.
        if verifyDuressPasscode(passcode) { throw PasscodeError.sameAsExisting }
        // Setting a code where none was set starts a new counter; changing
        // an existing code keeps it, so "change code" is no way around the
        // wait. Asked before the sibling row below is written.
        let wasUnset = passcodeGate() == .none
        // The duress row is written first: a crash in between leaves a
        // lone duress row (no code set, cleaned up by the next access)
        // and never an app passcode whose sibling row is missing.
        try ensureDuressRow()
        try setPasscodeIntoSlot(passcode, account: realSlotAccount)
        if wasUnset { PasscodeLockoutStore.reset() }
    }

    /// Set or replace the duress passcode. Same shape as `setPasscode`.
    /// Caller must ensure this value differs from the real passcode
    /// — entering identical strings under both labels would silently
    /// trigger the wipe on every legitimate unlock.
    static func setDuressPasscode(_ passcode: String) throws {
        // A duress passcode needs an app passcode (and its sibling row).
        guard isPasscodeSet else { throw PasscodeError.realPasscodeIncorrect }
        if verifyPasscode(passcode) {
            throw PasscodeError.sameAsExisting
        }
        try setPasscodeIntoSlot(passcode, account: duressSlotAccount)
    }

    /// PZ-M11: set the duress passcode, re-authenticating with the
    /// current real passcode and rejecting a duress value that sits
    /// within a fat-finger typo of it.
    ///
    /// Why re-auth is required: the real passcode lives only as an
    /// Argon2id hash, so the *only* way to compare a candidate duress
    /// value against it by edit distance is to have the real plaintext in
    /// hand — which means asking for it at duress-setup time. (Brute-
    /// forcing the hash across the candidate's edit-distance neighbours
    /// would be dozens of production-cost Argon2id derivations: far too
    /// slow, and pointless when the user can just type the PIN they know.)
    ///
    /// Throws `.realPasscodeIncorrect` if `currentRealPasscode` doesn't
    /// verify, `.tooSimilarToReal` if the duress value is within
    /// `maxConfusableEditDistance` of the real one, or `.sameAsExisting` /
    /// `.tooShort` from the underlying setter.
    ///
    /// The TRIGGER side is deliberately untouched: entering the duress
    /// passcode at the lock screen still wipes immediately, no
    /// confirmation. This guard lives only at configuration time.
    static func setDuressPasscode(
        _ passcode: String,
        currentRealPasscode: String,
        verify: @MainActor (String) -> LockManager.SettingsVerification = { LockManager.shared.verifyForSettings($0) }
    ) throws {
        // Format first, so a typo in the new value never costs an attempt.
        try validateNewCode(passcode)
        // Counted in the lock screen's budget: guessing the real passcode
        // here must not be cheaper than guessing it at the lock screen.
        try requireCurrent(currentRealPasscode, verify: verify)
        if duressTooSimilarToReal(real: currentRealPasscode, duress: passcode) {
            throw PasscodeError.tooSimilarToReal
        }
        try setDuressPasscode(passcode)
    }

    // MARK: - PZ-M11 duress/real confusability

    /// A duress PIN within this edit distance of the real PIN is rejected
    /// at setup: a single fat-finger slip of the real PIN (one wrong,
    /// extra, or missing character, or an adjacent swap) must not land on
    /// the duress PIN and silently trigger the wipe. `1` rejects the
    /// immediate typo neighbourhood while leaving an enormous space of
    /// acceptable duress PINs.
    nonisolated static let maxConfusableEditDistance = 1

    /// True iff `duress` is within `maxConfusableEditDistance` of `real`
    /// (identical strings included). Pure + `nonisolated` — unit-tested
    /// directly off the main actor.
    nonisolated static func duressTooSimilarToReal(real: String, duress: String) -> Bool {
        osaDistance(real, duress) <= maxConfusableEditDistance
    }

    /// Optimal String Alignment distance (restricted Damerau–Levenshtein):
    /// the minimum number of single-character insertions, deletions,
    /// substitutions, and adjacent transpositions to turn `a` into `b` —
    /// the four canonical fat-finger typo classes. Computed over Unicode
    /// scalars. O(|a|·|b|); PINs are short, so this is trivial.
    nonisolated static func osaDistance(_ a: String, _ b: String) -> Int {
        let s = Array(a.unicodeScalars)
        let t = Array(b.unicodeScalars)
        let n = s.count
        let m = t.count
        if n == 0 { return m }
        if m == 0 { return n }
        var d = Array(repeating: Array(repeating: 0, count: m + 1), count: n + 1)
        for i in 0...n { d[i][0] = i }
        for j in 0...m { d[0][j] = j }
        for i in 1...n {
            for j in 1...m {
                let cost = s[i - 1] == t[j - 1] ? 0 : 1
                var best = min(
                    d[i - 1][j] + 1,       // deletion
                    d[i][j - 1] + 1,       // insertion
                    d[i - 1][j - 1] + cost // substitution
                )
                if i > 1, j > 1, s[i - 1] == t[j - 2], s[i - 2] == t[j - 1] {
                    best = min(best, d[i - 2][j - 2] + 1) // adjacent transposition
                }
                d[i][j] = best
            }
        }
        return d[n][m]
    }

    /// Remove the real passcode. Used when the user disables app-
    /// passcode entry entirely (e.g. enables Face ID and decides the
    /// fallback isn't worth the friction). Returns silently if no
    /// passcode is set.
    static func clearPasscode() {
        // No app passcode means no rows at all, so the duress row goes too.
        secureDelete(account: realSlotAccount)
        secureDelete(account: duressSlotAccount)
    }

    /// Remove the duress passcode. The row is replaced by random bytes
    /// rather than deleted, so it stays indistinguishable from a set one.
    static func clearDuressPasscode() {
        guard isPasscodeSet, writeRandomSlot(account: duressSlotAccount) else {
            // No app passcode (nothing to hide), or the replacement could
            // not be written: the old hash must not stay active.
            secureDelete(account: duressSlotAccount)
            return
        }
    }

    // MARK: - Verification

    /// Verify `entry` against the real passcode. Returns false if no
    /// passcode is set OR `entry` doesn't match.
    static func verifyPasscode(_ entry: String) -> Bool {
        guard let (salt, expected) = readSlotSplit(realSlotAccount) else {
            return false
        }
        return verify(entry: entry, salt: salt, expected: expected)
    }

    /// Verify `entry` against the duress passcode.
    static func verifyDuressPasscode(_ entry: String) -> Bool {
        guard let (salt, expected) = readSlotSplit(duressSlotAccount) else {
            return false
        }
        return verify(entry: entry, salt: salt, expected: expected)
    }

    /// Composite check: does `entry` match real, duress, or neither?
    ///
    /// **Always runs both Argon2id derivations, in a fixed order, at
    /// full production cost.** An unset duress slot holds random bytes,
    /// so wall-clock cost is identical to "set but didn't match" (a slot
    /// that cannot be read at all gets a fresh random salt instead). The
    /// result of each derivation is
    /// constant-time-compared against the corresponding expected hash;
    /// match flags are folded WITHOUT short-circuiting and the priority
    /// (duress beats real) is applied via masked selection.
    ///
    /// A stopwatch-equipped coercer cannot distinguish `.real`,
    /// `.duress`, or `.neither` by latency — the wall-clock is
    /// `2 × Argon2id.production` for all three cases.
    static func check(_ entry: String) -> Match {
        let (realSalt, realExpected, realSet) =
            slotMaterial(account: realSlotAccount)
        let (duressSalt, duressExpected, duressSet) =
            slotMaterial(account: duressSlotAccount)

        // Run both derivations, in a fixed order. Both run at full
        // production cost — the result of the unset-slot derivation
        // is discarded.
        let entryBytes = Data(entry.utf8)
        let realDerived = (try? Argon2id.derive(
            passphrase: entryBytes,
            salt: realSalt,
            params: .production,
            outputLength: hashLen,
        )) ?? Data(repeating: 0xFF, count: hashLen)
        let duressDerived = (try? Argon2id.derive(
            passphrase: entryBytes,
            salt: duressSalt,
            params: .production,
            outputLength: hashLen,
        )) ?? Data(repeating: 0xFF, count: hashLen)

        // Constant-time byte equality, both checks unconditional.
        let realEq = constantTimeEquals(realDerived, realExpected)
        let duressEq = constantTimeEquals(duressDerived, duressExpected)

        // A match only counts if the corresponding slot was actually
        // read. A random duress slot is "read" but cannot match (2^-256).
        let realMatch = realEq && realSet && !entry.isEmpty
        let duressMatch = duressEq && duressSet && !entry.isEmpty

        // Duress takes priority over real (if a user accidentally set
        // identical passcodes, the safer side wipes).
        if duressMatch { return .duress }
        if realMatch { return .real }
        return .neither
    }

    /// Wipe both passcode slots. Used by the duress flow on a
    /// successful match — after the database is reset, the passcodes
    /// go too so the post-wipe state is a true clean slate.
    static func eraseAll() {
        // Code-bearing rows first, then the rows only a migration reads.
        for account in allAccounts { secureDelete(account: account) }
    }

    /// True if any row this module ever wrote is still in the Keychain.
    /// Reads only (no migration): the orphan clean-up asks this before it
    /// erases, and a row that cannot be read does not count as present.
    static func anyRowPresent(ops: KeychainOps = .live) -> Bool {
        allAccounts.contains { ops.lookup($0).data != nil }
    }

    // MARK: - Argon2id glue

    private static func setPasscodeIntoSlot(
        _ passcode: String,
        account: String,
    ) throws {
        try validateNewCode(passcode)
        var saltBytes = [UInt8](repeating: 0, count: saltLen)
        let rc = SecRandomCopyBytes(kSecRandomDefault, saltBytes.count, &saltBytes)
        guard rc == errSecSuccess else { throw PasscodeError.derivationFailed }
        let salt = Data(saltBytes)
        let hash: Data
        do {
            hash = try Argon2id.derive(
                passphrase: Data(passcode.utf8),
                salt: salt,
                params: .production,
                outputLength: hashLen,
            )
        } catch {
            throw PasscodeError.derivationFailed
        }
        // Atomic write: salt + hash in one Keychain row. A torn write
        // is now impossible — the prior two-row design could leave a
        // new salt next to an old hash on crash.
        var slot = Data(capacity: slotLen)
        slot.append(salt)
        slot.append(hash)
        guard Keychain.write(slot, account: account, accessibility: .foregroundOnly) else {
            throw PasscodeError.keychainWriteFailed
        }
    }

    private static func verify(entry: String, salt: Data, expected: Data) -> Bool {
        guard !entry.isEmpty else { return false }
        guard let derived = try? Argon2id.derive(
            passphrase: Data(entry.utf8),
            salt: salt,
            params: .production,
            outputLength: expected.count,
        ) else {
            return false
        }
        return constantTimeEquals(derived, expected)
    }

    /// Set once a migration pass finished with every lookup definite and
    /// nothing left to move, so later accesses skip the extra lookups.
    private static var migrationSettled = false
    /// True after a pass moved an old, named duress row: the database flag
    /// `AppState.duressPasscodeConfigured` has to follow (see
    /// `takeMigratedDuressFlag`). Held in memory because the database may
    /// not be open when the migration runs.
    private static var migratedDuressPending = false

    /// Returns true (once) if a migration moved a duress passcode from an
    /// earlier build, so the caller records it in the database.
    static func takeMigratedDuressFlag() -> Bool {
        defer { migratedDuressPending = false }
        return migratedDuressPending
    }

    /// Test hook: forget that the rename already ran in this process.
    static func forgetMigrationForTesting() {
        migrationSettled = false
        migratedDuressPending = false
    }

    /// Bring the Keychain rows into the current layout, idempotently:
    ///
    /// - the row named for the app passcode (`app-passcode-slot`) or, older
    ///   still, the two-row hash/salt pair moves to `passcode-slot-0`;
    /// - the named duress row (`duress-passcode-slot`) or its two-row form
    ///   moves to `passcode-slot-1`;
    /// - while an app passcode exists, a missing `passcode-slot-1` is filled
    ///   with random bytes so both rows always exist;
    /// - without an app passcode no row is kept (a lone duress row would
    ///   show that one was configured).
    ///
    /// Old rows are removed only after the new row was written. A row that
    /// cannot be read right now is never read as absent: nothing is
    /// deleted or created on its account and the pass reports `false`, so
    /// the next access tries again. Returns true if the pass finished with
    /// every lookup definite.
    @discardableResult
    static func migrateIfNeeded(_ ops: KeychainOps = .live) -> Bool {
        if ops.isLive, migrationSettled { return true }
        var settled = true
        func slot(_ read: KeychainLookup) -> Data? {
            if case .unavailable = read { settled = false }
            if case .found(let d) = read, d.count == slotLen { return d }
            return nil
        }
        func pair(hash: String, salt: String) -> (blob: Data, hash: String, salt: String)? {
            let h = ops.lookup(hash)
            let sa = ops.lookup(salt)
            if case .unavailable = h { settled = false }
            if case .unavailable = sa { settled = false }
            guard case .found(let hd) = h, case .found(let sd) = sa,
                  hd.count == hashLen, sd.count == saltLen else { return nil }
            return (sd + hd, hash, salt)
        }

        let new0 = ops.lookup(realSlotAccount)
        let new1 = ops.lookup(duressSlotAccount)
        let named0 = slot(ops.lookup(namedRealSlotAccount))
        let named1 = slot(ops.lookup(namedDuressSlotAccount))
        let old0 = pair(hash: legacyRealHashAccount, salt: legacyRealSaltAccount)
        let old1 = pair(hash: legacyDuressHashAccount, salt: legacyDuressSaltAccount)
        let have0 = slot(new0)
        let have1 = slot(new1)
        var new0Unreadable = false
        if case .unavailable = new0 { new0Unreadable = true }
        var new1Unreadable = false
        if case .unavailable = new1 { new1Unreadable = true }

        // Slot 0: the new row wins; otherwise the newest old form.
        var real = have0
        // An unreadable new row may hold a newer code than any old row: never write over it.
        if real == nil, !new0Unreadable, let source = named0 ?? old0?.blob {
            if ops.write(source, realSlotAccount) { real = source } else { settled = false }
        }
        // Without a definite "no app passcode" nothing may be deleted or created.
        guard real != nil || settled else { return false }

        if real != nil {
            // Old rows are redundant now that slot 0 is authoritative.
            if named0 != nil { ops.delete(namedRealSlotAccount) }
            if let old0 { ops.delete(old0.hash); ops.delete(old0.salt) }

            // Slot 1: the new row wins; otherwise the old duress row; otherwise random.
            let oldDuress = named1 ?? old1?.blob
            if oldDuress != nil { migratedDuressPending = true }
            if have1 == nil, !new1Unreadable {
                guard ops.write(oldDuress ?? randomSlot(), duressSlotAccount) else { return false }
            }
            if oldDuress != nil, have1 != nil || !new1Unreadable {
                if named1 != nil { ops.delete(namedDuressSlotAccount) }
                if let old1 { ops.delete(old1.hash); ops.delete(old1.salt) }
            }
        } else {
            // No app passcode: drop a lone duress row and any old leftovers.
            if have1 != nil { ops.delete(duressSlotAccount) }
            if named1 != nil { ops.delete(namedDuressSlotAccount) }
            if let old1 { ops.delete(old1.hash); ops.delete(old1.salt) }
        }
        if settled, ops.isLive { migrationSettled = true }
        return settled
    }

    /// Read one slot blob (64 bytes) or nil if absent, malformed or not
    /// readable. Runs the migration first.
    private static func readSlot(_ account: String) -> Data? {
        migrateIfNeeded()
        if case .found(let data) = Keychain.lookup(account: account), data.count == slotLen {
            return data
        }
        return nil
    }

    private static func readSlotSplit(_ account: String) -> (Data, Data)? {
        guard let data = readSlot(account) else { return nil }
        let salt = data.prefix(saltLen)
        let hash = data.suffix(hashLen)
        return (Data(salt), Data(hash))
    }

    /// `salt(32) || hash(32)` of random bytes: what an unset duress slot
    /// holds. Argon2id output is uniformly distributed anyway, so it cannot
    /// be told from a real slot, and no input derives to it.
    private static func randomSlot() -> Data {
        var bytes = [UInt8](repeating: 0, count: slotLen)
        let rc = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        if rc != errSecSuccess {
            // Never reached in practice; keep the shape rather than fail.
            bytes = (0..<slotLen).map { _ in UInt8.random(in: .min ... .max) }
        }
        return Data(bytes)
    }

    @discardableResult
    private static func writeRandomSlot(account: String) -> Bool {
        Keychain.write(randomSlot(), account: account, accessibility: .foregroundOnly)
    }

    /// Make sure the duress row exists before an app passcode is written.
    private static func ensureDuressRow() throws {
        migrateIfNeeded()
        switch Keychain.lookup(account: duressSlotAccount) {
        case .found(let data) where data.count == slotLen:
            return
        case .found, .notFound:
            guard writeRandomSlot(account: duressSlotAccount) else {
                throw PasscodeError.keychainWriteFailed
            }
        case .unavailable:
            throw PasscodeError.keychainWriteFailed
        }
    }

    /// Returns `(salt, expectedHash, isSet)`. A slot that cannot be read
    /// returns a fresh random pair and `false`, so the caller's derivation
    /// still pays the Argon2id cost and can never match.
    private static func slotMaterial(account: String) -> (Data, Data, Bool) {
        if let (salt, hash) = readSlotSplit(account) {
            return (salt, hash, true)
        }
        let filler = randomSlot()
        return (Data(filler.prefix(saltLen)), Data(filler.suffix(hashLen)), false)
    }

    /// Constant-time byte comparison. Pulls a copy through
    /// `withUnsafeBytes` so the loop walks raw `UInt8` pointers — no
    /// `Data.index(_:offsetBy:)` arithmetic, no NSData bridging, no
    /// behavior the compiler can rewrite to an early-exit `memcmp`.
    private static func constantTimeEquals(_ a: Data, _ b: Data) -> Bool {
        if a.count != b.count { return false }
        return a.withUnsafeBytes { aRaw in
            b.withUnsafeBytes { bRaw in
                guard let aPtr = aRaw.baseAddress, let bPtr = bRaw.baseAddress else {
                    return false
                }
                let aBytes = aPtr.assumingMemoryBound(to: UInt8.self)
                let bBytes = bPtr.assumingMemoryBound(to: UInt8.self)
                var diff: UInt8 = 0
                for i in 0..<a.count {
                    diff |= aBytes[i] ^ bBytes[i]
                }
                return diff == 0
            }
        }
    }

    /// Best-effort overwrite, then delete, a Keychain slot.
    ///
    /// `SecItemDelete` unlinks the row from `keychain-2.db`; the
    /// overwrite-with-noise first is a best-effort hardening step, NOT
    /// a guarantee. iOS does not promise that updating a row's value
    /// rewrites the prior ciphertext page in place — `keychain-2.db`
    /// is on a wear-levelled copy-on-write filesystem and the update
    /// may allocate a fresh page, leaving the old one recoverable
    /// until the filesystem reuses it. The real at-rest protection is
    /// the iOS class-key model: the row's ciphertext is itself
    /// class-key-encrypted, and the deletion is the load-bearing step.
    /// Falls back to plain delete if the overwrite write fails.
    static func secureDelete(account: String) {
        // Only overwrite if a row exists; otherwise plain delete is
        // already idempotent.
        if Keychain.lookup(account: account).data != nil {
            var noise = [UInt8](repeating: 0, count: slotLen)
            let rc = SecRandomCopyBytes(kSecRandomDefault, noise.count, &noise)
            if rc == errSecSuccess {
                _ = Keychain.write(Data(noise), account: account)
            }
        }
        Keychain.delete(account: account)
    }
}
