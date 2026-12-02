import Foundation
import PizziniCryptoCore
import Testing

/// True when the test host can use the keychain the app uses.
///
/// On iOS (device and simulator) always. On macOS the app uses the
/// data-protection keychain (`kSecUseDataProtectionKeychain`), which a
/// process only gets with a provisioning profile that grants the
/// application identifier: a host signed with a profile (Xcode on a
/// registered Mac, CI release signing) passes, a host signed without one
/// gets errSecMissingEntitlement (-34018) on every write. Tests that need
/// real keychain items are skipped in that case, with this reason, rather
/// than reported as failures of the code under test (docs/MAC.md).
enum KeychainTestSupport {
    static let usable: Bool = {
        let account = "pizzini.test.keychain-probe"
        let ok = Keychain.write(Data([1]), account: account)
        _ = Keychain.delete(account: account)
        return ok
    }()

    static let skipReason: Comment = "needs the data-protection keychain, which this test host has no provisioning profile for"
}
