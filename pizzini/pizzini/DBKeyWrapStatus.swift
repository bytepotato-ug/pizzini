import Foundation
import os
import Security

private let statusLog = Logger(subsystem: "app.pizzini", category: "dbkey")

/// Why the database key is still wrapped with P-256 only although the OS
/// has Secure Enclave ML-KEM. Carries no key material: only a category,
/// a Keychain status or the name of an error type.
enum HybridFailure: Equatable {
    /// Creating or loading the ML-KEM key failed; the payload is the error type name.
    case kemKeyCreation(String)
    /// The hybrid row (or the key handle row) could not be written.
    case storeWrite
    /// The hybrid blob did not open again through the real keys.
    case selfCheck
    /// A Keychain row could not be read (for example a locked Keychain).
    case unavailable(OSStatus)
    /// No attempt has been recorded in this process (yet).
    case notAttempted
}

/// What the settings screen shows about the stored database key.
enum WrapStatus: Equatable {
    case hybrid
    /// The OS has no Secure Enclave ML-KEM: P-256 only is the expected state.
    case legacyExpected
    /// The OS can do hybrid but the row is still legacy.
    case legacyDespiteOS26(HybridFailure)
}

/// Remembers the last reason the hybrid wrap could not be set up and logs
/// the first one per instance (the production instance lives for the
/// process). The log line is static text plus a category and an error type
/// name, never a key value.
final class HybridFailureLog: @unchecked Sendable {
    private let lock = NSLock()
    private var current: HybridFailure?
    private var logged = false

    var last: HybridFailure? {
        lock.lock(); defer { lock.unlock() }
        return current
    }

    func record(_ failure: HybridFailure) {
        lock.lock()
        current = failure
        let first = !logged
        logged = true
        lock.unlock()
        guard first else { return }
        statusLog.notice("hybrid wrap not set up, legacy wrap kept: \(Self.describe(failure), privacy: .public)")
    }

    func clear() {
        lock.lock(); defer { lock.unlock() }
        current = nil
    }

    static func describe(_ failure: HybridFailure) -> String {
        switch failure {
        case .kemKeyCreation(let type): return "kem key creation failed (\(type))"
        case .storeWrite: return "store write failed"
        case .selfCheck: return "self check failed"
        case .unavailable(let status): return "keychain unavailable (\(status))"
        case .notAttempted: return "not attempted"
        }
    }
}

/// Carries the stage that failed out of `freshHybridBlob`.
struct HybridStageError: Error {
    let failure: HybridFailure
}
