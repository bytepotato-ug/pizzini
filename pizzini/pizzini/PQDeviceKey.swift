import CryptoKit
import Foundation
import PizziniCryptoCore

/// The `Q_dev` key of this device on Apple platforms (docs/PROTOCOL.md 11.12).
///
/// `Q_dev` is an ML-DSA-65 key that belongs to one device: it signs the device proof of a first PreKey message and, on device 1, the
/// co-signature of a group operation or bootstrap. On iOS and macOS 26 and later it lives in the Secure Enclave
/// (`SecureEnclave.MLDSA65`): the private key never leaves the chip, only an opaque handle that is useless on another device is kept
/// in the Keychain, and it is never part of a backup, a transfer or a linking. Everywhere else, and wherever the enclave refuses, the
/// crypto core keeps a software key of its own in the device store (also never exported): this file then does nothing.
///
/// The core asks for signatures through a closure; it never sees the key. `Session.setPQDeviceSigner` is not persisted, so
/// `ChatStore.session`'s `didSet` registers the key again after every load.
enum PQDeviceKeyProvider {
    static let keychainAccount = "pizzini.pq-device-key.se.v1"
    static let publicKeyLength = 1952
    static let signatureLength = 3309
    /// FIPS 204 allows at most 255 bytes of context; CryptoKit must only ever see well-formed input (some OS 26 builds trap instead
    /// of throwing).
    static let maxContextLength = 255

    /// Make the Secure Enclave key the `Q_dev` of `session`, if this device has one. True if the enclave key is in use.
    @discardableResult
    static func register(on session: Session, items: DBKeyItemStore = KeychainItemStore()) -> Bool {
        guard #available(iOS 26.0, macOS 26.0, *), let signer = secureEnclaveSigner(items: items) else {
            session.setPQDeviceSigner(publicKey: nil, sign: nil)
            return false
        }
        return session.setPQDeviceSigner(publicKey: signer.publicKey, sign: signer.sign)
    }

    /// The enclave key, made on first use and loaded from the Keychain after that. nil where the enclave is not there (simulators,
    /// older systems) or refuses.
    @available(iOS 26.0, macOS 26.0, *)
    static func secureEnclaveSigner(items: DBKeyItemStore) -> (publicKey: Data, sign: @Sendable (Data, Data) -> Data?)? {
        guard SecureEnclave.isAvailable else { return nil }
        guard let key = loadOrCreate(items: items) else { return nil }
        let publicKey = key.publicKey.rawRepresentation
        guard publicKey.count == publicKeyLength else { return nil }
        return (publicKey, { message, context in
            guard context.count <= maxContextLength, let sig = try? key.signature(for: message, context: context),
                  sig.count == signatureLength else { return nil }
            return sig
        })
    }

    @available(iOS 26.0, macOS 26.0, *)
    private static func loadOrCreate(items: DBKeyItemStore) -> SecureEnclave.MLDSA65.PrivateKey? {
        switch items.lookup(account: keychainAccount) {
        case .unavailable:
            // The handle may be there: a new key would change the device's signing identity. Keep the software key this run.
            return nil
        case .found(let persisted):
            if !persisted.isEmpty, persisted.count < 16_384,
               let key = try? SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: persisted) {
                return key
            }
        case .notFound:
            break
        }
        // Default access control: after first unlock, this device only, no biometry: the same posture as the database key wrap,
        // so a message that arrives while the phone is locked can still be signed for.
        guard let key = try? SecureEnclave.MLDSA65.PrivateKey() else { return nil }
        guard items.write(key.dataRepresentation, account: keychainAccount) else { return nil }
        return key
    }

    /// Forget the handle (a wipe): the key itself cannot be exported, so nothing else is left.
    static func forget(items: DBKeyItemStore = KeychainItemStore()) {
        _ = items.delete(account: keychainAccount)
    }
}
