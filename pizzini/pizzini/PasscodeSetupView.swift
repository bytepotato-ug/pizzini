import SwiftUI

/// Setup / change surface for the real or duress passcode. Two
/// entry fields (passcode + confirm), both `SecureField`, with a
/// minimum-length and a "matches" gate before the Save button
/// enables. The actual Argon2id derivation runs in
/// `AppPasscode.setPasscode` / `setDuressPasscode` after Save.
///
/// Distinct from `PasscodeEntryView` so this view never tries to
/// _validate_ — it only writes. Validation of an old passcode (for
/// the "change passcode" path) is done by mounting
/// `PasscodeEntryView` first, then transitioning to this view on
/// successful unlock.
struct PasscodeSetupView: View {
    enum Mode: Sendable, Equatable {
        case real
        case duress
    }

    let mode: Mode
    let onSaved: () -> Void
    var onCancel: () -> Void

    @State private var entry: String = ""
    @State private var confirm: String = ""
    /// PZ-M11: the user's current real passcode, re-entered when setting
    /// a duress passcode. Required so setup can reject a duress value
    /// within a fat-finger typo of the real one — the real passcode is
    /// stored only as a hash, so the plaintext must be supplied here.
    /// In `.real` mode it is shown only when an app passcode is already
    /// set (changing the code), and then proves the user knows it.
    @State private var currentReal: String = ""
    /// Whether an app passcode exists when the sheet opens. An unreadable
    /// code row counts as set: the field is shown and the save is refused
    /// with a retry hint, never written over.
    @State private var needsCurrent: Bool = AppPasscode.passcodeGate() != .none
    @State private var errorMessage: String?
    @State private var inFlight: Bool = false
    @FocusState private var focusedField: Field?

    private enum Field: Hashable { case currentReal, entry, confirm }

    var body: some View {
        NavigationStack {
            Form {
                if mode == .duress || needsCurrent {
                    // PZ-M11: re-authenticate with the current real
                    // passcode so setup can compare the two by edit
                    // distance and reject a typo-confusable duress value.
                    Section {
                        SecureField("Current passcode", text: $currentReal)
                            .keyboardType(.asciiCapable)
                            .hardenedTextInput()
                            .focused($focusedField, equals: .currentReal)
                            .submitLabel(.next)
                            .onSubmit { focusedField = .entry }
                    } footer: {
                        if mode == .duress {
                            Text("Confirm your real passcode to set the duress passcode.")
                        } else {
                            Text("Confirm your current passcode to change it.", comment: "Footer on the screen where the user changes the app passcode, above the field for the current passcode")
                        }
                    }
                }
                Section {
                    // No `.textContentType(.newPassword)` on either field
                    // — that hint asks iOS to offer "Save to iCloud
                    // Keychain" + "Suggest strong password" overlays,
                    // which for a local lock-screen passcode is wrong on
                    // every axis: we don't want it iCloud-synced (defeats
                    // the device-pin contract), the Argon2id derivation
                    // is ours and a Keychain entry can't replay it, and
                    // the AutoFill overlay machinery triggers the
                    // per-keystroke "variant selector cell index number
                    // could not be found" UIKit chatter on iOS 26.
                    SecureField(
                        mode == .real ? "New passcode" : "New duress passcode",
                        text: $entry,
                    )
                    .keyboardType(.asciiCapable)
                    .hardenedTextInput()
                    .focused($focusedField, equals: .entry)
                    .submitLabel(.next)
                    .onSubmit { focusedField = .confirm }

                    SecureField("Confirm", text: $confirm)
                        .keyboardType(.asciiCapable)
                        .hardenedTextInput()
                        .focused($focusedField, equals: .confirm)
                        .submitLabel(.done)
                        .onSubmit(save)
                } footer: {
                    Text(footerText)
                }

                if let errorMessage {
                    Section {
                        Text(errorMessage)
                            .font(.caption)
                            .foregroundStyle(.red)
                    }
                }
            }
            .formStyle(.grouped)
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", systemImage: "xmark", action: onCancel)
                        .compactToolbarLabel()
                        .disabled(inFlight)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save", systemImage: "checkmark", action: save)
                        .compactToolbarLabel()
                        .disabled(!canSave || inFlight)
                }
            }
            .onAppear { focusedField = mode == .duress || needsCurrent ? .currentReal : .entry }
        }
        .interactiveDismissDisabled()
    }

    private static func retryText(_ retryAt: Date) -> String {
        let fmt = DateFormatter()
        fmt.timeStyle = .short
        fmt.dateStyle = .none
        return fmt.string(from: retryAt)
    }

    private var title: String {
        mode == .real
            ? String(localized: "Set app passcode", comment: "Navigation title of the screen where the user sets the app passcode")
            : String(localized: "Set duress passcode", comment: "Navigation title of the screen where the user sets the duress passcode")
    }

    private var footerText: String {
        switch mode {
        case .real:
            return Biometry.named(String(localized: "At least \(AppPasscode.minLength) characters. You'll be asked for this passcode whenever Face ID isn't used to unlock Pizzini.", comment: "Footer on the screen where the user sets the app passcode. The placeholder is the minimum length"))
        case .duress:
            return String(localized: "At least \(AppPasscode.minLength) characters. If you ever enter this passcode at the lock screen, Pizzini wipes every message, contact, and key, and re-opens to an empty state. Choose something memorable but distinct from your real passcode.", comment: "Footer on the screen where the user sets the duress passcode. The placeholder is the minimum length")
        }
    }

    private var canSave: Bool {
        let base = !entry.isEmpty
            && entry.count >= AppPasscode.minLength
            && entry == confirm
        // PZ-M11: duress setup also needs the current real passcode, and so
        // does changing an existing app passcode.
        return mode == .duress || needsCurrent ? base && !currentReal.isEmpty : base
    }

    private func save() {
        guard canSave, !inFlight else { return }
        inFlight = true
        errorMessage = nil
        let toSet = entry
        let realEntered = currentReal
        Task { @MainActor in
            await Task.yield()
            defer { inFlight = false }
            do {
                switch mode {
                case .real:
                    try AppPasscode.setPasscode(toSet, current: needsCurrent ? realEntered : nil)
                case .duress:
                    try AppPasscode.setDuressPasscode(toSet, currentRealPasscode: realEntered)
                }
                entry = ""
                confirm = ""
                currentReal = ""
                onSaved()
            } catch AppPasscode.PasscodeError.tooShort(let min) {
                errorMessage = String(localized: "Passcode must be at least \(min) characters.", comment: "Error on the passcode setup screen. The placeholder is the minimum length")
            } catch AppPasscode.PasscodeError.realPasscodeIncorrect {
                errorMessage = String(localized: "That isn't your current passcode.", comment: "Error on the duress passcode setup screen when the real passcode was entered wrong")
            } catch AppPasscode.PasscodeError.tooSimilarToReal {
                errorMessage = String(localized: "Too close to your real passcode — a single typo could wipe by accident. Choose something more clearly different.", comment: "Error on the duress passcode setup screen")
            } catch AppPasscode.PasscodeError.sameAsExisting {
                errorMessage = mode == .duress
                    ? String(localized: "Duress passcode can't match your real passcode.", comment: "Error on the duress passcode setup screen")
                    : String(localized: "The app passcode can't match your duress passcode.", comment: "Error on the app passcode setup screen when the new code equals the duress passcode, which would wipe the app at every unlock")
            } catch AppPasscode.PasscodeError.tooWeak {
                errorMessage = String(localized: "That passcode is too easy to guess. Choose a less common one.", comment: "Error on the passcode setup screen when the new passcode is a repeat, a sequence or a very common code")
            } catch AppPasscode.PasscodeError.blocked(let retryAt) {
                errorMessage = String(localized: "Too many failed attempts. Try again at \(Self.retryText(retryAt)).", comment: "Error on the passcode entry screen after too many wrong attempts. The placeholder is a time of day such as 3:45 PM")
            } catch AppPasscode.PasscodeError.unavailable {
                errorMessage = String(localized: "Try again in a moment.", comment: "Error on the passcode entry screen when the app cannot read its stored lock state yet, for example right after a restart of the device")
            } catch AppPasscode.PasscodeError.keychainWriteFailed {
                errorMessage = String(localized: "Couldn't save to Keychain — try again.", comment: "Error on the passcode setup screen when the Keychain write failed")
            } catch {
                errorMessage = String(localized: "Couldn't save the passcode. Try again.", comment: "Generic error on the passcode setup screen")
            }
        }
    }
}
