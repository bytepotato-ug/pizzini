import CryptoKit
import Foundation
import os
import PizziniCryptoCore
import Security

private let hybridLog = Logger(subsystem: "app.pizzini", category: "dbkey")

// MARK: - Item store seam

/// Where `DBKeyWrapManager` keeps its Keychain rows. Production is
/// `KeychainItemStore`; tests inject an in-memory store that can drop
/// every mutation from the Nth one on, which is what a process death
/// looks like to the rows left behind.
protocol DBKeyItemStore {
    /// Three-valued on purpose: a row that cannot be read right now is not a
    /// row that is not there (see `KeychainLookup`).
    func lookup(account: String) -> KeychainLookup
    /// `false` = the row was not written.
    func write(_ data: Data, account: String) -> Bool
    /// `true` = confirmed gone (or never there).
    func delete(account: String) -> Bool
}

struct KeychainItemStore: DBKeyItemStore {
    func lookup(account: String) -> KeychainLookup { Keychain.lookup(account: account) }
    func write(_ data: Data, account: String) -> Bool { Keychain.write(data, account: account) }
    func delete(account: String) -> Bool { Keychain.delete(account: account) }
}

// MARK: - Hybrid wrap format and combiner

/// The hybrid seed wrap, format version 2.
///
/// The seed is encrypted to TWO recipient keys at once: the existing
/// device P-256 key (ECDH) and a device ML-KEM-1024 key (KEM). Both
/// shared secrets feed one HKDF, so the wrapping key is at least as
/// strong as the stronger of the two schemes: a quantum break of P-256
/// alone, or a flaw found in ML-KEM alone, does not expose the seed.
///
/// ```
/// offset  size  field
///   0       5   magic "PZDBW"
///   5       1   format version (2)
///   6       1   suite (1 = P-256 ECDH + ML-KEM-1024)
///   7      65   ephemeral P-256 public key, X9.63 uncompressed
///  72    1568   ML-KEM-1024 ciphertext
/// 1640      60   AES-256-GCM combined box (12 nonce, 32 seed, 16 tag)
/// total 1700
/// ```
///
/// key = HKDF-SHA256(ikm = ecdhSecret(32) || kemSecret(32),
///                   salt = salt label,
///                   info = label || suite || SHA256(recipient P-256 pub)
///                          || SHA256(recipient ML-KEM pub)
///                          || ephemeral pub || KEM ciphertext)
/// The AES-GCM AAD is everything before the box (header, ephemeral key,
/// KEM ciphertext). Binding the recipient keys and both ciphertexts into
/// the KDF input is the X-Wing style combiner: a ciphertext cannot be
/// replayed under a different recipient.
enum DBKeyHybridWrap {
    enum WrapError: Error, Equatable {
        case malformed
        case unsupportedVersion(UInt8)
        case unsupportedSuite(UInt8)
        case badSecretLength
        case authenticationFailed
    }

    static let magic = Data("PZDBW".utf8)
    static let version: UInt8 = 2
    static let suiteP256MLKEM1024: UInt8 = 1
    static let ephemeralLength = 65
    static let kemCiphertextLength = 1568
    static let sealedLength = 12 + 32 + 16
    static let headerLength = 7
    static let totalLength = headerLength + ephemeralLength + kemCiphertextLength + sealedLength

    static let kdfSalt = Data("pizzini/db-key-wrap/v2/salt".utf8)
    static let kdfLabel = Data("pizzini/db-key-wrap/v2/P256+MLKEM1024".utf8)

    /// True iff the blob carries the hybrid magic. Legacy ECIES blobs
    /// start with 0x04 (an uncompressed EC point), never with "PZDB".
    static func hasMagic(_ blob: Data) -> Bool {
        blob.count >= magic.count && blob.prefix(magic.count) == magic
    }

    /// The combiner, exposed for tests: both inputs must be 32 bytes and
    /// both influence every output bit.
    static func combine(
        ecdhSecret: Data,
        kemSecret: Data,
        context: Data,
    ) throws -> SymmetricKey {
        guard ecdhSecret.count == 32, kemSecret.count == 32 else {
            throw WrapError.badSecretLength
        }
        let ikm = SymmetricKey(data: ecdhSecret + kemSecret)
        return HKDF<SHA256>.deriveKey(
            inputKeyMaterial: ikm,
            salt: kdfSalt,
            info: context,
            outputByteCount: 32,
        )
    }

    private static func context(
        recipientP256: Data,
        recipientKEM: Data,
        ephemeral: Data,
        kemCiphertext: Data,
    ) -> Data {
        var info = kdfLabel
        info.append(suiteP256MLKEM1024)
        info.append(Data(SHA256.hash(data: recipientP256)))
        info.append(Data(SHA256.hash(data: recipientKEM)))
        info.append(ephemeral)
        info.append(kemCiphertext)
        return info
    }

    /// Encrypt `seed` to the recipient's public keys. Needs no private
    /// key, so it runs wherever the public keys are known.
    static func wrap(seed: Data, recipient: DBKeyHybridRecipient) throws -> Data {
        let p256Pub = try recipient.p256PublicX963()
        let kemPub = try recipient.kemPublicRaw()

        let eph = P256.KeyAgreement.PrivateKey()
        let ephPub = eph.publicKey.x963Representation
        let peer = try P256.KeyAgreement.PublicKey(x963Representation: p256Pub)
        let ecdh = try eph.sharedSecretFromKeyAgreement(with: peer)
        let ecdhBytes = ecdh.withUnsafeBytes { Data($0) }

        let enc = try recipient.kemEncapsulate()
        guard enc.encapsulated.count == kemCiphertextLength else { throw WrapError.malformed }
        let kemBytes = enc.sharedSecret.withUnsafeBytes { Data($0) }

        let ctx = context(
            recipientP256: p256Pub,
            recipientKEM: kemPub,
            ephemeral: ephPub,
            kemCiphertext: enc.encapsulated,
        )
        let key = try combine(ecdhSecret: ecdhBytes, kemSecret: kemBytes, context: ctx)

        var header = magic
        header.append(version)
        header.append(suiteP256MLKEM1024)
        let aad = header + ephPub + enc.encapsulated
        let box = try AES.GCM.seal(seed, using: key, authenticating: aad)
        guard let combined = box.combined else { throw WrapError.malformed }
        return aad + combined
    }

    /// Recover the seed. Both private operations must succeed.
    static func unwrap(_ blob: Data, recipient: DBKeyHybridRecipient) throws -> Data {
        let blob = Data(blob) // zero-based indices
        guard hasMagic(blob) else { throw WrapError.malformed }
        guard blob.count >= headerLength else { throw WrapError.malformed }
        let ver = blob[5]
        guard ver == version else { throw WrapError.unsupportedVersion(ver) }
        let suite = blob[6]
        guard suite == suiteP256MLKEM1024 else { throw WrapError.unsupportedSuite(suite) }
        guard blob.count == totalLength else { throw WrapError.malformed }

        let ephEnd = headerLength + ephemeralLength
        let ctEnd = ephEnd + kemCiphertextLength
        let ephPub = blob.subdata(in: headerLength ..< ephEnd)
        let kemCT = blob.subdata(in: ephEnd ..< ctEnd)
        let sealed = blob.subdata(in: ctEnd ..< blob.count)
        let aad = blob.subdata(in: 0 ..< ctEnd)

        let ecdhBytes = try recipient.p256Agree(ephemeralPublicX963: ephPub)
        let kemBytes = try recipient.kemDecapsulate(kemCT)
        let ctx = context(
            recipientP256: try recipient.p256PublicX963(),
            recipientKEM: try recipient.kemPublicRaw(),
            ephemeral: ephPub,
            kemCiphertext: kemCT,
        )
        let key = try combine(ecdhSecret: ecdhBytes, kemSecret: kemBytes, context: ctx)
        do {
            let box = try AES.GCM.SealedBox(combined: sealed)
            return try AES.GCM.open(box, using: key, authenticating: aad)
        } catch {
            throw WrapError.authenticationFailed
        }
    }
}

// MARK: - Recipient (the two device keys)

/// The two device keys the hybrid wrap is addressed to.
protocol DBKeyKEM {
    /// Raw ML-KEM-1024 public key.
    var publicRaw: Data { get }
    func encapsulate() throws -> (sharedSecret: Data, ciphertext: Data)
    func decapsulate(_ ciphertext: Data) throws -> Data
}

/// Creates and reloads the ML-KEM key. Production persists the Secure
/// Enclave key's opaque `dataRepresentation`; tests persist a software
/// key's seed.
protocol DBKeyKEMFactory {
    func create() throws -> (key: DBKeyKEM, persisted: Data)
    func load(persisted: Data) throws -> DBKeyKEM
}

/// P-256 side is a `SecKey` (Secure Enclave in production, a software key
/// in tests), because the existing wrap row is a `SecKey` ECIES item and
/// the same key must serve both formats.
struct DBKeyHybridRecipient {
    let p256: SecKey
    let kem: DBKeyKEM

    func p256PublicX963() throws -> Data {
        guard let pub = SecKeyCopyPublicKey(p256),
              let raw = SecKeyCopyExternalRepresentation(pub, nil) as Data?
        else { throw DBKeyHybridWrap.WrapError.malformed }
        return raw
    }

    func p256Agree(ephemeralPublicX963: Data) throws -> Data {
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
            kSecAttrKeySizeInBits as String: 256,
        ]
        var err: Unmanaged<CFError>?
        guard let peer = SecKeyCreateWithData(ephemeralPublicX963 as CFData, attrs as CFDictionary, &err),
              let shared = SecKeyCopyKeyExchangeResult(
                  p256, .ecdhKeyExchangeStandard, peer, [:] as CFDictionary, &err,
              ) as Data?
        else { throw DBKey.DBKeyError.unwrapFailed }
        return shared
    }

    func kemPublicRaw() throws -> Data { kem.publicRaw }
    func kemEncapsulate() throws -> (sharedSecret: SymmetricKey, encapsulated: Data) {
        let r = try kem.encapsulate()
        return (SymmetricKey(data: r.sharedSecret), r.ciphertext)
    }
    func kemDecapsulate(_ ct: Data) throws -> Data { try kem.decapsulate(ct) }
}

// MARK: - CryptoKit-backed KEM keys

/// Software ML-KEM-1024. Used by tests (and available in the simulator,
/// where the Secure Enclave is not). Never used in production wrapping.
@available(iOS 26.0, macOS 26.0, *)
struct SoftwareMLKEM1024Key: DBKeyKEM {
    let key: MLKEM1024.PrivateKey
    var publicRaw: Data { key.publicKey.rawRepresentation }
    func encapsulate() throws -> (sharedSecret: Data, ciphertext: Data) {
        let r = try key.publicKey.encapsulate()
        return (r.sharedSecret.withUnsafeBytes { Data($0) }, r.encapsulated)
    }
    func decapsulate(_ ciphertext: Data) throws -> Data {
        // CryptoKit must only ever see well-formed input: some OS 26
        // builds trap (`try!` inside CryptoKit) instead of throwing.
        guard ciphertext.count == DBKeyHybridWrap.kemCiphertextLength else {
            throw DBKeyHybridWrap.WrapError.malformed
        }
        return try key.decapsulate(ciphertext).withUnsafeBytes { Data($0) }
    }
}

@available(iOS 26.0, macOS 26.0, *)
struct SoftwareMLKEM1024Factory: DBKeyKEMFactory {
    func create() throws -> (key: DBKeyKEM, persisted: Data) {
        let k = try MLKEM1024.PrivateKey()
        return (SoftwareMLKEM1024Key(key: k), k.seedRepresentation)
    }
    static let seedLength = 64
    func load(persisted: Data) throws -> DBKeyKEM {
        // ML-KEM seeds are exactly 64 bytes (FIPS 203 d || z). Any other
        // length is rejected here, before CryptoKit can trap on it.
        guard persisted.count == Self.seedLength else { throw DBKeyHybridWrap.WrapError.malformed }
        return SoftwareMLKEM1024Key(key: try MLKEM1024.PrivateKey(seedRepresentation: persisted, publicKey: nil))
    }
}

/// Secure Enclave ML-KEM-1024 (CryptoKit, iOS 26 / macOS 26). The private
/// key never leaves the chip; only the opaque `dataRepresentation`, which
/// is useless off this device, is stored in the Keychain.
@available(iOS 26.0, macOS 26.0, *)
struct SecureEnclaveMLKEM1024Key: DBKeyKEM {
    let key: SecureEnclave.MLKEM1024.PrivateKey
    var publicRaw: Data { key.publicKey.rawRepresentation }
    func encapsulate() throws -> (sharedSecret: Data, ciphertext: Data) {
        // Encapsulation only needs the public key; it runs in software.
        let r = try key.publicKey.encapsulate()
        return (r.sharedSecret.withUnsafeBytes { Data($0) }, r.encapsulated)
    }
    func decapsulate(_ ciphertext: Data) throws -> Data {
        // CryptoKit must only ever see well-formed input: some OS 26
        // builds trap (`try!` inside CryptoKit) instead of throwing.
        guard ciphertext.count == DBKeyHybridWrap.kemCiphertextLength else {
            throw DBKeyHybridWrap.WrapError.malformed
        }
        return try key.decapsulate(ciphertext).withUnsafeBytes { Data($0) }
    }
}

@available(iOS 26.0, macOS 26.0, *)
struct SecureEnclaveMLKEM1024Factory: DBKeyKEMFactory {
    func create() throws -> (key: DBKeyKEM, persisted: Data) {
        // Default access control: after first unlock, this device only,
        // no biometry: same posture as the P-256 wrap key, so the wrap
        // can be opened while the phone is locked after first unlock.
        let k = try SecureEnclave.MLKEM1024.PrivateKey()
        return (SecureEnclaveMLKEM1024Key(key: k), k.dataRepresentation)
    }
    func load(persisted: Data) throws -> DBKeyKEM {
        SecureEnclaveMLKEM1024Key(key: try SecureEnclave.MLKEM1024.PrivateKey(dataRepresentation: persisted))
    }
}

// MARK: - Manager: formats, creation, migration

/// Owns the seed-wrap row and decides between the legacy ECIES format and
/// the hybrid v2 format. `DBKey` builds the production instance; tests
/// build one over an in-memory store and software keys.
struct DBKeyWrapManager {
    enum Format: Equatable {
        case none
        case legacyECIES
        case hybridV2
        /// Carries the hybrid magic but a version/suite this build does
        /// not know (written by a newer build). Never touched.
        case unknown
    }

    let store: DBKeyItemStore
    let wrapAccount: String
    let kemAccount: String
    /// The device P-256 `SecKey` (creates it if absent).
    let p256: () throws -> SecKey
    /// `nil` when the OS has no Secure Enclave ML-KEM: stay on legacy.
    let kemFactory: DBKeyKEMFactory?
    /// Last reason the hybrid wrap could not be set up; read by `status()`.
    var failures = HybridFailureLog()

    /// Where the stored key stands, for the settings screen. A hybrid-magic
    /// row of an unknown version counts as hybrid: it was written by a newer
    /// build that only writes hybrid rows.
    func status() -> WrapStatus {
        guard kemFactory != nil else { return .legacyExpected }
        switch format() {
        case .hybridV2, .unknown: return .hybrid
        case .none, .legacyECIES: return .legacyDespiteOS26(failures.last ?? .notAttempted)
        }
    }

    func format() -> Format {
        // Diagnostics only: an unreadable row reports `.none` here, and nothing is decided from it.
        guard let blob = store.lookup(account: wrapAccount).data else { return .none }
        return Self.classify(blob)
    }

    static func classify(_ blob: Data) -> Format {
        if DBKeyHybridWrap.hasMagic(blob) {
            return (blob.count > 6
                && blob[blob.startIndex + 5] == DBKeyHybridWrap.version
                && blob[blob.startIndex + 6] == DBKeyHybridWrap.suiteP256MLKEM1024)
                ? .hybridV2 : .unknown
        }
        return .legacyECIES
    }

    // MARK: Read / create

    func unwrapOrCreateSeed() throws -> Data {
        switch store.lookup(account: wrapAccount) {
        case .unavailable(let status):
            // The row may exist. Creating a new seed now would orphan the
            // database it keys, so nothing is created and nothing is written.
            throw DBKey.DBKeyError.keychainUnavailable(status)
        case .found(let blob):
            switch Self.classify(blob) {
            case .hybridV2:
                return try hybridUnwrap(blob)
            case .legacyECIES:
                let seed = try legacyUnwrap(blob)
                migrateToHybridBestEffort(seed: seed, legacyBlob: blob)
                return seed
            case .unknown, .none:
                // Written by a newer build. Fail loudly and delete nothing.
                throw DBKey.DBKeyError.unwrapFailed
            }
        case .notFound:
            break
        }
        var bytes = [UInt8](repeating: 0, count: 32)
        defer { bytes.withUnsafeMutableBufferPointer { _ = memset($0.baseAddress, 0, $0.count) } }
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
            throw DBKey.DBKeyError.wrapFailed
        }
        let seed = Data(bytes)
        if kemFactory != nil {
            do {
                let blob = try freshHybridBlob(seed: seed)
                if store.write(blob, account: wrapAccount) {
                    failures.clear()
                    return seed
                }
                failures.record(.storeWrite)
            } catch {
                failures.record((error as? HybridStageError)?.failure ?? .selfCheck)
            }
        }
        let legacy = try legacyWrap(seed)
        guard store.write(legacy, account: wrapAccount) else { throw DBKey.DBKeyError.keychainWriteFailed }
        return seed
    }

    // MARK: Migration

    /// Rewrap a legacy seed under the hybrid scheme. Never throws: a
    /// failure leaves the (working) legacy row and the next launch retries.
    ///
    /// Order, and why every crash point is safe:
    ///  1. Load or create the ML-KEM key, persist its handle under
    ///     `kemAccount`. A crash here leaves an unused handle; the wrap
    ///     row is still legacy and opens.
    ///  2. Build the hybrid blob in memory and unwrap it again through the
    ///     real keys. Nothing is written until it returns the same seed.
    ///  3. Replace the wrap row in ONE Keychain update. There is no
    ///     instant with no row, or with a half-written row: before the
    ///     update the legacy blob opens, after it the hybrid blob opens.
    ///  4. Read the row back and unwrap it once more. On mismatch, put
    ///     the legacy blob back.
    /// The legacy blob is replaced, not deleted: deleting the row would
    /// make an older build see "database but no key material" and unlink
    /// the database (`SQLiteStorage.bootstrap` orphan check #1).
    @discardableResult
    func migrateToHybridBestEffort(seed: Data, legacyBlob: Data) -> Bool {
        guard kemFactory != nil else { return false }
        do {
            let blob = try freshHybridBlob(seed: seed)
            guard store.write(blob, account: wrapAccount) else {
                failures.record(.storeWrite)
                return false
            }
            if let back = store.lookup(account: wrapAccount).data,
               let check = try? hybridUnwrap(back), check == seed {
                failures.clear()
                return true
            }
            _ = store.write(legacyBlob, account: wrapAccount)
            failures.record(.selfCheck)
            hybridLog.error("hybrid rewrap read-back failed; legacy wrap restored")
            return false
        } catch {
            failures.record((error as? HybridStageError)?.failure ?? .selfCheck)
            hybridLog.notice("hybrid rewrap skipped; legacy wrap kept")
            return false
        }
    }

    /// Steps 1 and 2: key handle persisted, blob built and verified in
    /// memory. Does NOT touch `wrapAccount`.
    private func freshHybridBlob(seed: Data) throws -> Data {
        guard let factory = kemFactory else { throw DBKey.DBKeyError.enclaveUnavailable(errSecUnimplemented) }
        let kem: DBKeyKEM
        do {
            kem = try loadOrCreateKEM(factory)
        } catch DBKey.DBKeyError.keychainUnavailable(let status) {
            throw HybridStageError(failure: .unavailable(status))
        } catch DBKey.DBKeyError.keychainWriteFailed {
            throw HybridStageError(failure: .storeWrite)
        } catch {
            throw HybridStageError(failure: .kemKeyCreation(String(describing: type(of: error))))
        }
        do {
            let recipient = DBKeyHybridRecipient(p256: try p256(), kem: kem)
            let blob = try DBKeyHybridWrap.wrap(seed: seed, recipient: recipient)
            guard try DBKeyHybridWrap.unwrap(blob, recipient: recipient) == seed else {
                throw DBKey.DBKeyError.wrapFailed
            }
            return blob
        } catch {
            throw HybridStageError(failure: .selfCheck)
        }
    }

    /// The stored handle is wrapped in a small checked envelope:
    /// `"PZKEM" || 1 || SHA-256(handle) || handle`. Whatever bytes sit in
    /// the Keychain row are only handed to CryptoKit after the envelope
    /// verifies, so corruption (and casual tampering) takes the error path
    /// instead of reaching key-decoding code. The public key is never
    /// parsed from stored bytes: it is re-derived from the private key.
    static func sealHandle(_ handle: Data) -> Data {
        Data("PZKEM".utf8) + Data([1]) + Data(SHA256.hash(data: handle)) + handle
    }

    static func openHandle(_ stored: Data) -> Data? {
        let stored = Data(stored)
        let head = 5 + 1 + 32
        guard stored.count > head, stored.prefix(5) == Data("PZKEM".utf8), stored[5] == 1 else { return nil }
        let digest = stored.subdata(in: 6 ..< head)
        let handle = stored.subdata(in: head ..< stored.count)
        return Data(SHA256.hash(data: handle)) == digest ? handle : nil
    }

    /// `nil` = no usable handle (absent, damaged, or refused by the factory).
    /// Throws when the row cannot be read at all: that is not "absent", and
    /// the caller must not replace the handle on that basis.
    private func loadKEM(_ factory: DBKeyKEMFactory) throws -> DBKeyKEM? {
        let stored: Data
        switch store.lookup(account: kemAccount) {
        case .found(let d): stored = d
        case .notFound: return nil
        case .unavailable(let status): throw DBKey.DBKeyError.keychainUnavailable(status)
        }
        guard let handle = Self.openHandle(stored) else { return nil }
        return try? factory.load(persisted: handle)
    }

    private func loadOrCreateKEM(_ factory: DBKeyKEMFactory) throws -> DBKeyKEM {
        if let kem = try loadKEM(factory) { return kem }
        // Absent or unloadable handle. Only reachable while the wrap row
        // is still legacy (a hybrid row with a lost handle is the same
        // unrecoverable state as a lost Secure Enclave key), so replacing
        // the handle cannot orphan a hybrid blob.
        let made = try factory.create()
        guard store.write(Self.sealHandle(made.persisted), account: kemAccount) else {
            throw DBKey.DBKeyError.keychainWriteFailed
        }
        return made.key
    }

    // MARK: Hybrid open

    private func hybridUnwrap(_ blob: Data) throws -> Data {
        guard let factory = kemFactory, let kem = try loadKEM(factory)
        else { throw DBKey.DBKeyError.unwrapFailed }
        do {
            return try DBKeyHybridWrap.unwrap(blob, recipient: DBKeyHybridRecipient(p256: try p256(), kem: kem))
        } catch let e as DBKey.DBKeyError {
            throw e
        } catch {
            throw DBKey.DBKeyError.unwrapFailed
        }
    }

    // MARK: Legacy ECIES (format of every build before the hybrid wrap)

    static let legacyAlgorithm = SecKeyAlgorithm.eciesEncryptionStandardX963SHA256AESGCM

    func legacyWrap(_ seed: Data) throws -> Data {
        guard let pub = SecKeyCopyPublicKey(try p256()),
              let wrapped = SecKeyCreateEncryptedData(pub, Self.legacyAlgorithm, seed as CFData, nil)
        else { throw DBKey.DBKeyError.wrapFailed }
        return wrapped as Data
    }

    func legacyUnwrap(_ blob: Data) throws -> Data {
        guard let plain = SecKeyCreateDecryptedData(try p256(), Self.legacyAlgorithm, blob as CFData, nil)
        else { throw DBKey.DBKeyError.unwrapFailed }
        return plain as Data
    }
}
