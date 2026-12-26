import LocalAuthentication

/// The biometric unlock this device has. The texts say "Face ID" in every language; a Mac and some iPads have Touch ID.
enum Biometry {
    static let isTouchID: Bool = {
        #if os(macOS)
        return true
        #else
        let context = LAContext()
        // `biometryType` is only filled in after this call, whatever it returns.
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        return context.biometryType == .touchID
        #endif
    }()

    static var symbol: String { isTouchID ? "touchid" : "faceid" }

    /// Apple's product names are the same in all languages, so the translated text only needs the name swapped.
    static func named(_ text: String, touchID: Bool = isTouchID) -> String {
        touchID ? text.replacingOccurrences(of: "Face ID", with: "Touch ID") : text
    }
}
