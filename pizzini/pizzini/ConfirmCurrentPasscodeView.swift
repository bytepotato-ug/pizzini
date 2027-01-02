import SwiftUI

/// Sheet that asks for the current app passcode before something that
/// weakens the protection of the account, such as removing the passcode.
/// `perform` receives what was typed and does the work (it checks the code
/// itself, in the lock screen's counter); this view only maps the errors.
struct ConfirmCurrentPasscodeView: View {
    let title: String
    let actionTitle: String
    let perform: (String) throws -> Void
    let onDone: () -> Void
    let onCancel: () -> Void

    @State private var entry = ""
    @State private var errorMessage: String?
    @State private var inFlight = false
    @FocusState private var focused: Bool

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    SecureField("Current passcode", text: $entry)
                        .keyboardType(.asciiCapable)
                        .hardenedTextInput()
                        .focused($focused)
                        .submitLabel(.done)
                        .onSubmit(confirm)
                } footer: {
                    Text("Enter your current app passcode to continue.", comment: "Footer on the screen that asks for the current app passcode before removing a passcode")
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
                    Button(actionTitle, systemImage: "checkmark", action: confirm)
                        .compactToolbarLabel()
                        .disabled(entry.isEmpty || inFlight)
                }
            }
            .onAppear { focused = true }
        }
        .interactiveDismissDisabled()
    }

    private func confirm() {
        guard !entry.isEmpty, !inFlight else { return }
        inFlight = true
        errorMessage = nil
        let typed = entry
        Task { @MainActor in
            await Task.yield()
            defer { inFlight = false }
            do {
                try perform(typed)
                entry = ""
                onDone()
            } catch AppPasscode.PasscodeError.realPasscodeIncorrect {
                errorMessage = String(localized: "That isn't your current passcode.", comment: "Error on the duress passcode setup screen when the real passcode was entered wrong")
            } catch AppPasscode.PasscodeError.blocked(let retryAt) {
                let fmt = DateFormatter()
                fmt.timeStyle = .short
                fmt.dateStyle = .none
                errorMessage = String(localized: "Too many failed attempts. Try again at \(fmt.string(from: retryAt)).", comment: "Error on the passcode entry screen after too many wrong attempts. The placeholder is a time of day such as 3:45 PM")
            } catch AppPasscode.PasscodeError.unavailable {
                errorMessage = String(localized: "Try again in a moment.", comment: "Error on the passcode entry screen when the app cannot read its stored lock state yet, for example right after a restart of the device")
            } catch {
                errorMessage = String(localized: "Couldn't save the passcode. Try again.", comment: "Generic error on the passcode setup screen")
            }
        }
    }
}
