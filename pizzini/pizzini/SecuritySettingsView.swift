import SwiftUI

/// User-facing controls for the biometric lock, the app passcode,
/// and the duress passcode. Pushed via NavigationLink from the
/// parent `SettingsView`, so it owns its Form rows but NOT the
/// NavigationStack or the trailing "Done" button — the parent
/// settings screen handles dismissal.
///
/// Lock rules:
///   - Face ID toggle: on/off, unchanged from the pre-duress design.
///   - App passcode: optional when Face ID is on (fallback / duress
///     entry point), MANDATORY when Face ID is off (otherwise the
///     duress check has nothing to compare against).
///   - Duress passcode: always optional; requires an app passcode to
///     be set first (the duress check runs alongside the real
///     check, so without a real passcode the only way to trigger
///     duress would be to set EVERY entry as the duress one — bad
///     UX).
struct SecuritySettingsView: View {
    @Bindable var store: ChatStore

    @State private var error: String?
    @State private var inFlight = false

    // Passcode sheet presentation state.
    @State private var settingPasscode = false
    @State private var settingDuressPasscode = false
    @State private var confirmRemoveOtherDevices = false
    /// Which removal is waiting for the current app passcode.
    @State private var removing: PasscodeRemoval?
    /// Failure text of a device confirmation (Face ID or device passcode).
    @State private var confirmError: String?
    @State private var removalResult: DeviceListPublishResult?
    @State private var passcodeChangeAuthShown = false
    @State private var duressAuthShown = false
    /// True when the user is in the "change passcode" flow and the
    /// PasscodeEntryView is verifying the current passcode before we
    /// allow them to set a new one. Distinguishes "tap Change → enter
    /// current → enter new" from "tap Set → enter new" (no current).
    @State private var verifyingCurrentForChange = false

    /// `@State` shadows for the AppPasscode helpers so the view re-
    /// renders when the user adds/removes a passcode without us
    /// having to chase the underlying Keychain.
    @State private var hasPasscode: Bool = AppPasscode.isPasscodeSet
    @State private var wrapStatus: WrapStatus?
    /// Read from the database: the Keychain rows of the two codes look
    /// alike on purpose, so they cannot tell. Needs an app passcode.
    private var hasDuressPasscode: Bool {
        hasPasscode && store.state.duressPasscodeConfigured
    }

    private enum PasscodeRemoval: Identifiable {
        case appPasscode
        case duressPasscode
        var id: Self { self }
    }

    var body: some View {
        Form {
            faceIDSection
            if store.state.biometricLockEnabled {
                autoLockSection
            }
            passcodeSection
            duressPasscodeSection
            keyProtectionSection

            if let error = error ?? confirmError {
                Section {
                    Text(error)
                        .font(.caption)
                        .foregroundStyle(.red)
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("App lock")
        .navigationBarTitleDisplayMode(.inline)
        .task { wrapStatus = DBKey.wrapStatus }
        .sheet(isPresented: $settingPasscode) {
            PasscodeSetupView(
                mode: .real,
                onSaved: {
                    settingPasscode = false
                    hasPasscode = AppPasscode.isPasscodeSet
                    error = nil
                },
                onCancel: { settingPasscode = false },
            )
        }
        .sheet(item: $removing) { which in
            ConfirmCurrentPasscodeView(
                title: which == .appPasscode
                    ? String(localized: "Remove passcode", comment: "Title of the screen that asks for the current app passcode before the app passcode is removed")
                    : String(localized: "Remove duress passcode", comment: "Title of the screen that asks for the current app passcode before the duress passcode is removed"),
                actionTitle: String(localized: "Remove", comment: "Button on the screen that asks for the current app passcode before a passcode is removed"),
                perform: { typed in
                    switch which {
                    case .appPasscode: try AppPasscode.removePasscode(current: typed)
                    case .duressPasscode: try AppPasscode.removeDuressPasscode(current: typed)
                    }
                },
                onDone: {
                    switch which {
                    case .appPasscode: afterPasscodeRemoved()
                    case .duressPasscode: store.setDuressPasscodeConfigured(false)
                    }
                    removing = nil
                },
                onCancel: { removing = nil },
            )
        }
        .sheet(isPresented: $settingDuressPasscode) {
            PasscodeSetupView(
                mode: .duress,
                onSaved: {
                    settingDuressPasscode = false
                    store.setDuressPasscodeConfigured(true)
                    error = nil
                },
                onCancel: { settingDuressPasscode = false },
            )
        }
    }

    // MARK: - Sections

    @ViewBuilder
    private var keyProtectionSection: some View {
        if let wrapStatus {
            Section {
                LabeledContent {
                    Text(wrapStatus == .hybrid
                        ? String(localized: "Secure Enclave, P-256 and ML-KEM-1024", comment: "Value of the Key protection row in the security settings: the database key is protected by the Secure Enclave with a classical and a post-quantum algorithm")
                        : String(localized: "Secure Enclave, P-256", comment: "Value of the Key protection row in the security settings: the database key is protected by the Secure Enclave with the classical algorithm only"))
                } label: {
                    Text("Key protection", comment: "Row title in the security settings for how the stored database key is protected")
                }
            } footer: {
                if case .legacyDespiteOS26 = wrapStatus {
                    Text("Post-quantum protection of the stored key could not be set up on this device. Pizzini tries again at every start.", comment: "Footer under the Key protection row when the post-quantum protection of the database key is missing although the system supports it")
                }
            }
        }
    }

    private var faceIDSection: some View {
        Section {
            Toggle(isOn: Binding(
                get: { store.state.biometricLockEnabled },
                set: { handleFaceIDToggle(target: $0) }
            )) {
                Label(Biometry.named(String(localized: "Require Face ID")), systemImage: Biometry.symbol)
            }
            .disabled(inFlight)
        } header: {
            Text("App lock")
        } footer: {
            if !store.state.biometricLockEnabled && !hasPasscode {
                Text(Biometry.named(String(localized: "Pizzini will open without authentication. Set Face ID or a passcode to require unlock.")))
            } else {
                Text(Biometry.named(String(localized: "Pizzini will require Face ID (or your device passcode) to open the app and to read messages.")))
            }
        }
    }

    private var autoLockSection: some View {
        Section {
            Picker(
                "Lock when backgrounded",
                selection: Binding(
                    get: { store.state.autoLockTimeout },
                    set: { handleAutoLock(target: $0) }
                )
            ) {
                ForEach(AutoLockTimeout.allCases, id: \.self) { option in
                    Text(option.label).tag(option)
                }
            }
            .pickerStyle(.inline)
            .labelsHidden()
        } header: {
            Text("Auto-lock")
        } footer: {
            Text("How long Pizzini stays unlocked after you switch away from it.")
        }
    }

    private var passcodeSection: some View {
        Section {
            if hasPasscode {
                Button("Change passcode") {
                    settingPasscode = true
                }
                Button("Remove passcode", role: .destructive) {
                    removing = .appPasscode
                }
                .disabled(removePasscodeBlocked)
            } else {
                Button("Set passcode") {
                    // The first code is the one that locks the owner out if a
                    // stranger sets it, so the device owner confirms first.
                    PresenceGate.live.perform(
                        reason: String(localized: "Confirm it is you before an app passcode is set", comment: "Reason line in the Face ID or passcode prompt before the first app passcode is set"),
                        message: $confirmError,
                    ) { settingPasscode = true }
                }
            }
        } header: {
            Text("App passcode")
        } footer: {
            Text(passcodeFooter)
        }
    }

    private var duressPasscodeSection: some View {
        Section {
            if hasDuressPasscode {
                Button("Change duress passcode") {
                    settingDuressPasscode = true
                }
                Button("Remove duress passcode", role: .destructive) {
                    removing = .duressPasscode
                }
            } else {
                Button("Set duress passcode") {
                    settingDuressPasscode = true
                }
                .disabled(!hasPasscode)
            }
            if store.myDeviceID == 1, store.devices.ownDevices.count > 1 {
                Button(String(localized: "Remove all other devices", comment: "Button in the duress passcode section that removes every linked device except this one"), role: .destructive) {
                    confirmRemoveOtherDevices = true
                }
            }
        } header: {
            Text("Duress passcode")
        } footer: {
            Text(duressFooter)
        }
        .confirmationDialog(
            Text(verbatim: String(localized: "Remove all other devices?", comment: "Title of the confirmation before removing every linked device")),
            isPresented: $confirmRemoveOtherDevices,
            titleVisibility: .visible,
        ) {
            Button(String(localized: "Remove all other devices", comment: "Destructive confirmation button that removes every linked device except this one"), role: .destructive) {
                PresenceGate.live.perform(
                    reason: String(localized: "Confirm it is you before all other devices are removed", comment: "Reason line in the Face ID or passcode prompt before every linked device is removed"),
                    message: $confirmError,
                ) { removalResult = store.removeAllOtherDevices() }
            }
        } message: {
            Text(verbatim: String(localized: "Only this device keeps your account.", comment: "Message of the confirmation before removing every linked device"))
        }
        .deviceRemovalNotice($removalResult)
    }

    // MARK: - Footers

    private var passcodeFooter: String {
        if hasPasscode {
            return Biometry.named(String(localized: "Required to unlock Pizzini when Face ID is unavailable. Long-press anywhere on the lock screen to enter it.", comment: "Footer text under the App passcode section in Security settings when a passcode is set"))
        }
        if store.state.biometricLockEnabled {
            return Biometry.named(String(localized: "Optional. When set, you can long-press anywhere on the lock screen to enter your passcode instead of using Face ID.", comment: "Footer text under the App passcode section in Security settings when no passcode is set and Face ID is on"))
        }
        return Biometry.named(String(localized: "Required if Face ID is off. Without one, Pizzini opens without authentication.", comment: "Footer text under the App passcode section in Security settings when no passcode is set and Face ID is off"))
    }

    private var duressFooter: String {
        let base = duressFooterBase
        if store.myDeviceID != 1 {
            // A linked device has no "Remove all other devices": only the main device removes devices.
            return base + " " + String(localized: "It wipes only this device. Your main device keeps your account and can remove this device in Settings, Linked devices.", comment: "Sentence appended to the duress passcode footer on a linked device (not the main device)")
        }
        if store.devices.ownDevices.count > 1 {
            return base + " " + String(localized: "It wipes only this device. Your linked devices keep working and keep your account: remove them first, with Remove all other devices or in Settings, Linked devices. A wiped main device can no longer remove them; only a restore from a backup gives that back.", comment: "Sentence appended to the duress passcode footer on the main device when other devices are linked to the account")
        }
        return base
    }

    private var duressFooterBase: String {
        if !hasPasscode {
            return String(localized: "Set an app passcode first. The duress passcode is checked alongside it — without a real passcode there's no path to enter either one.", comment: "Footer text under the Duress passcode section in Security settings when no app passcode exists yet")
        }
        if hasDuressPasscode {
            return String(localized: "Entering this passcode at the lock screen wipes every message, contact, and key, and re-opens Pizzini to an empty state. The wipe is silent — there's no warning prompt.", comment: "Footer text under the Duress passcode section in Security settings when a duress passcode is set")
        }
        return String(localized: "Optional. If you ever enter this passcode at the lock screen, Pizzini wipes every message, contact, and key, and re-opens to an empty state. Use it if you're ever forced to unlock the app against your will.", comment: "Footer text under the Duress passcode section in Security settings when no duress passcode is set yet")
    }

    private var removePasscodeBlocked: Bool {
        // If Face ID is off, the user can't have NO unlock path —
        // removing the passcode in that state would leave the app
        // gateless. Block it. They can either enable Face ID first
        // or live with the passcode.
        !store.state.biometricLockEnabled
    }

    // MARK: - Actions

    private func handleFaceIDToggle(target enable: Bool) {
        error = nil
        inFlight = true
        Task { @MainActor in
            defer { inFlight = false }
            do {
                let reason = enable
                    ? Biometry.named(String(localized: "Confirm Face ID for Pizzini", comment: "Reason line in the system Face ID prompt when the user turns on Face ID lock in Security settings"))
                    : String(localized: "Disable Pizzini's app lock", comment: "Reason line in the system Face ID prompt when the user turns off the app lock in Security settings")
                try await LockManager.shared.authenticate(reason: reason)
                if !enable && !hasPasscode {
                    // Disabling Face ID without a passcode set means
                    // the lock gate would be lifted entirely. We
                    // allow the toggle but flag the consequence in
                    // the footer copy; the user can still set a
                    // passcode in the row below.
                }
                store.setBiometricLockEnabled(enable)
            } catch LockManager.AuthError.cancelled {
                // Leave the toggle as-is.
            } catch LockManager.AuthError.unavailable(let msg) {
                error = msg
            } catch LockManager.AuthError.failed(let msg) {
                error = msg
            } catch {
                self.error = String(describing: error)
            }
        }
    }

    /// Lengthening the time the app stays unlocked weakens the lock, so it
    /// asks the device owner; shortening it does not.
    private func handleAutoLock(target: AutoLockTimeout) {
        guard AutoLockTimeout.isLoosening(from: store.state.autoLockTimeout, to: target) else {
            store.setAutoLockTimeout(target)
            return
        }
        PresenceGate.live.perform(
            reason: String(localized: "Confirm it is you before the auto-lock is relaxed", comment: "Reason line in the Face ID or passcode prompt before the auto-lock time is made longer"),
            message: $confirmError,
        ) { store.setAutoLockTimeout(target) }
    }

    /// The passcode rows were removed (the duress row goes with them: duress
    /// is meaningless without a real code).
    private func afterPasscodeRemoved() {
        store.setDuressPasscodeConfigured(false)
        hasPasscode = AppPasscode.isPasscodeSet
        if !store.state.biometricLockEnabled {
            LockManager.shared.unlockBecauseDisabled()
        }
    }
}
