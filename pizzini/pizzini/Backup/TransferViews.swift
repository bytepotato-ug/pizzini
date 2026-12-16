import SwiftUI
import UniformTypeIdentifiers

/// Shared check-number view: both phones show the same six digits and the user
/// confirms they match before any data moves.
struct CheckNumberView: View {
    let number: String
    let note: String
    let confirmTitle: String
    let onMatch: () -> Void
    let onDiffer: () -> Void

    var body: some View {
        VStack(spacing: 18) {
            Text(verbatim: String(localized: "Compare the numbers", comment: "Headline of the step in a device transfer where the user compares a number on both phones"))
                .font(.title2.bold())
            Text(verbatim: String(localized: "Both phones must show the same number. If they differ, someone else may be connected. Stop and start again.", comment: "Explanation of the check number during a device transfer"))
                .font(.body)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            Text(verbatim: note)
                .font(.callout.weight(.semibold))
                .multilineTextAlignment(.center)
            Text(verbatim: number)
                .font(.system(size: 44, weight: .bold, design: .monospaced))
                .accessibilityLabel(Text(verbatim: number.map(String.init).joined(separator: " ")))
                .padding(.vertical, 8)
            Button(action: onMatch) {
                Text(verbatim: confirmTitle)
                    .font(.headline)
                    .frame(maxWidth: .infinity)
                    .padding()
                    .prominentLabelText()
            }
            .buttonStyle(.borderedProminent)
            Button(role: .destructive, action: onDiffer) {
                Text(verbatim: String(localized: "The numbers are different", comment: "Button during a device transfer when the two phones show different numbers"))
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
            }
            .buttonStyle(.bordered)
        }
    }
}

struct FailureView: View {
    let failure: TransferFailure
    let retryTitle: String
    let onRetry: () -> Void

    var body: some View {
        VStack(spacing: 16) {
            Image(systemName: "exclamationmark.triangle.fill").font(.system(size: 48)).foregroundStyle(.orange)
            Text(verbatim: failure.message).multilineTextAlignment(.center)
            Button(action: onRetry) {
                Text(verbatim: retryTitle).font(.headline).frame(maxWidth: .infinity).padding().prominentLabelText()
            }
            .buttonStyle(.borderedProminent)
        }
    }
}

/// "Is your Pizzini on the other phone?": the screen for a phone that cannot know
/// whether the transfer completed. Used inside the transfer screens and, after a
/// relaunch, by `ContentView`. The phone stays OFF the relays until the user decides.
struct TransferInDoubtView: View {
    enum Role { case oldPhone, newPhone }

    let role: Role
    var checking = false
    var onCheckAgain: (() -> Void)?
    /// Erase this phone (the old phone after the transfer, or the new phone's copy).
    let onErase: () -> Void
    /// Old phone: the transfer did not happen. New phone: the old phone is erased.
    let onResolved: () -> Void
    @State private var confirmResolve = false
    @State private var confirmErase = false

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                Image(systemName: "exclamationmark.triangle.fill").font(.system(size: 48)).foregroundStyle(.orange)
                Text(verbatim: headline).font(.title3.bold()).multilineTextAlignment(.center)
                Text(verbatim: bodyText).multilineTextAlignment(.center)
                if role == .oldPhone, let onCheckAgain {
                    Button(action: onCheckAgain) {
                        HStack {
                            if checking { ProgressView() }
                            Text(verbatim: String(localized: "Ask the new phone again", comment: "Button on the old phone after an unclear device transfer that asks the new phone again whether it has everything"))
                        }
                        .frame(maxWidth: .infinity).padding(.vertical, 8)
                    }
                    .buttonStyle(.bordered)
                    .disabled(checking)
                }
                Button(role: .destructive) { confirmErase = true } label: {
                    Text(verbatim: eraseTitle).font(.headline).frame(maxWidth: .infinity).padding()
                }
                .buttonStyle(.borderedProminent)
                Button { confirmResolve = true } label: {
                    Text(verbatim: resolveTitle).frame(maxWidth: .infinity).padding(.vertical, 8)
                }
                .buttonStyle(.bordered)
            }
            .padding(24)
        }
        .confirmationDialog(eraseTitle, isPresented: $confirmErase, titleVisibility: .visible) {
            Button(eraseTitle, role: .destructive, action: onErase)
            Button(String(localized: "Cancel", comment: "Cancel button of a confirmation during a device transfer"), role: .cancel) {}
        } message: {
            Text(verbatim: role == .oldPhone
                 ? String(localized: "All Pizzini data on this phone is erased for good. Do this only if the new phone shows your chats.", comment: "Confirmation message on the old phone before it erases itself after an unclear transfer")
                 : String(localized: "The copy on this phone is erased for good and Pizzini starts empty. Your chats stay on the old phone.", comment: "Confirmation message on the new phone before it erases its copy after an unclear transfer"))
        }
        .confirmationDialog(resolveTitle, isPresented: $confirmResolve, titleVisibility: .visible) {
            Button(resolveTitle, role: .destructive, action: onResolved)
            Button(String(localized: "Cancel", comment: "Cancel button of a confirmation during a device transfer"), role: .cancel) {}
        } message: {
            Text(verbatim: role == .oldPhone
                 ? String(localized: "Choose this only if the new phone shows an error or no chats. If both phones go online with your Pizzini, messages get lost.", comment: "Confirmation message on the old phone before it goes back online after an unclear transfer")
                 : String(localized: "Choose this only after you erased Pizzini on the old phone. If both phones go online with your Pizzini, messages get lost.", comment: "Confirmation message on the new phone before it goes online after an unclear transfer"))
        }
    }

    private var headline: String {
        role == .oldPhone
            ? String(localized: "The transfer may have completed", comment: "Headline on the old phone when it is unclear whether the new phone has everything")
            : String(localized: "Your Pizzini is now on this phone", comment: "Headline on the new phone when the data is imported but the old phone was not told")
    }

    private var bodyText: String {
        role == .oldPhone
            ? String(localized: "All your data was sent, but the new phone's answer did not arrive. Look at the new phone. If it shows your chats, erase this phone. If it shows an error or nothing, choose that the transfer did not work. Asking the new phone again only works for about 10 minutes after the transfer. This phone stays offline until you decide.", comment: "Explanation on the old phone when it is unclear whether the transfer completed")
            : String(localized: "The data arrived and is imported, but the old phone did not hear it. Erase Pizzini on the old phone now: open Settings, Transfer to a new phone, and choose Erase this phone, or reinstall the app. This phone stays offline until then.", comment: "Explanation on the new phone when the data is imported but the old phone was not told, with instructions to erase the old phone")
    }

    private var eraseTitle: String {
        role == .oldPhone
            ? String(localized: "Erase this phone", comment: "Button on the old phone that erases all Pizzini data after an unclear transfer")
            : String(localized: "Erase this copy and start over", comment: "Button on the new phone that erases the imported copy after an unclear transfer")
    }

    private var resolveTitle: String {
        role == .oldPhone
            ? String(localized: "The transfer did not work", comment: "Button on the old phone: the user saw the new phone did not get the data, so this phone goes back online")
            : String(localized: "I erased the old phone", comment: "Button on the new phone: the user erased Pizzini on the old phone, so this phone goes online")
    }
}

// MARK: - Old phone (Settings)

/// Settings, Transfer to a new phone. Asks for Face ID or the passcode, scans
/// the code on the new phone, and erases this phone after the new one confirmed.
struct TransferToNewPhoneView: View {
    @Bindable var store: ChatStore
    @State private var flow = TransferSendFlow()
    @State private var authError: String?
    /// Fresh confirmation of the device owner, handed to the flow with the
    /// scanned code. Every start, the retry included, needs a new one.
    @State private var presence: PresenceToken?
    @State private var scanning = false
    @State private var scanError: String?
    @Environment(\.dismiss) private var dismiss

    private var phaseContent: some View {
        VStack(spacing: 20) {
            switch flow.phase {
            case .idle: intro
            case .connecting:
                ProgressView()
                Text(verbatim: String(localized: "Connecting to the new phone. Keep both phones unlocked and close together.", comment: "Status on the old phone during a device transfer while it looks for the new phone"))
                    .multilineTextAlignment(.center)
                cancelButton
            case .checking(let number):
                CheckNumberView(
                    number: number,
                    note: String(localized: "The new phone, in front of you, must show this same number right now.", comment: "Instruction under the check number on the old phone during a device transfer"),
                    confirmTitle: String(localized: "The numbers match", comment: "Button on the old phone during a device transfer to confirm both phones show the same number"),
                    onMatch: { flow.confirmCheckNumber() },
                    onDiffer: { flow.rejectCheckNumber() },
                )
                Text(verbatim: String(localized: "After you confirm here and on the new phone, the transfer starts.", comment: "Hint below the check number on the old phone"))
                    .font(.footnote).foregroundStyle(.secondary).multilineTextAlignment(.center)
            case .sending(let progress):
                ProgressView(value: progress)
                Text(verbatim: String(localized: "Sending your data to the new phone. Do not close Pizzini.", comment: "Status on the old phone while the data is being sent during a device transfer"))
                    .multilineTextAlignment(.center)
            case .waitingForNewPhone:
                ProgressView()
                Text(verbatim: String(localized: "Waiting for the new phone to confirm.", comment: "Status on the old phone while it waits for the new phone to confirm it has everything"))
            case .grace(let left):
                Image(systemName: "checkmark.circle.fill").font(.system(size: 56)).foregroundStyle(.green)
                Text(verbatim: String(localized: "The new phone has everything. This phone is erased in \(left) seconds.", comment: "Status on the old phone after the new phone confirmed everything. The placeholder is the number of seconds until this phone erases itself"))
                    .multilineTextAlignment(.center)
                Button(role: .destructive) { flow.eraseNow() } label: {
                    Text(verbatim: String(localized: "Erase now", comment: "Button on the old phone that skips the countdown and erases this phone"))
                        .font(.headline).frame(maxWidth: .infinity).padding()
                }
                .buttonStyle(.borderedProminent)
                Button { flow.stopAfterHandover() } label: {
                    Text(verbatim: String(localized: "Stop, this is not my phone", comment: "Button on the old phone during the countdown before it erases itself: the user does not recognise the receiving device"))
                        .frame(maxWidth: .infinity).padding(.vertical, 8)
                }
                .buttonStyle(.bordered)
            case .mayHaveCompleted(let checking):
                TransferInDoubtView(
                    role: .oldPhone, checking: checking,
                    onCheckAgain: { flow.checkAgain() },
                    onErase: { flow.eraseNow() },
                    onResolved: { flow.transferDidNotHappen() },
                )
            case .handedOver:
                Image(systemName: "exclamationmark.triangle.fill").font(.system(size: 48)).foregroundStyle(.red)
                Text(verbatim: String(localized: "Your data was already handed over", comment: "Headline on the old phone after the user stopped the erase countdown"))
                    .font(.title3.bold())
                Text(verbatim: String(localized: "The other device has a full copy of your chats and your identity. If it was not your own new phone, make a new identity now: your contacts will need to add you again. This phone stays offline until you choose.", comment: "Explanation on the old phone after the user stopped the erase countdown"))
                    .multilineTextAlignment(.center)
                Button(role: .destructive) { flow.resetIdentityAndKeepPhone() } label: {
                    Text(verbatim: String(localized: "Make a new identity and keep this phone", comment: "Button on the old phone that resets the identity after data was handed to an unknown device"))
                        .font(.headline).frame(maxWidth: .infinity).padding()
                }
                .buttonStyle(.borderedProminent)
                Button { flow.eraseNow() } label: {
                    Text(verbatim: String(localized: "Erase this phone", comment: "Button on the old phone that erases all Pizzini data after an unclear transfer"))
                        .frame(maxWidth: .infinity).padding(.vertical, 8)
                }
                .buttonStyle(.bordered)
            case .erasing:
                ProgressView()
                Text(verbatim: String(localized: "The new phone has everything. Erasing this phone.", comment: "Status on the old phone while it erases itself at the end of a device transfer"))
            case .finished:
                Image(systemName: "checkmark.circle.fill").font(.system(size: 56)).foregroundStyle(.green)
                Text(verbatim: String(localized: "Done. Pizzini on this phone has been erased.", comment: "Final message on the old phone after a device transfer"))
            case .failed(let failure):
                FailureView(failure: failure, retryTitle: String(localized: "Try again", comment: "Button after a failed device transfer")) {
                    // A retry confirms again, like the first start.
                    flow.cancel()
                    Task { await authenticateAndScan() }
                }
            }
        }
    }

    var body: some View {
        StepPage { phaseContent }
        .padding(.horizontal, PizziniStyle.page)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        .navigationTitle(Text(verbatim: String(localized: "Transfer to a new phone", comment: "Title of the device transfer screen on the old phone")))
        .navigationBarTitleDisplayMode(.inline)
        .navigationBarBackButtonHidden(isBusy)
        .interactiveDismissDisabled(isBusy)
        .onDisappear { if !isBusy { flow.cancel() } }
        .fullScreenCover(isPresented: $scanning) {
            QRScannerView(
                onScanned: { text in
                    scanning = false
                    do {
                        let payload = try TransferQRPayload.parse(text)
                        guard let token = presence, flow.start(scanned: payload, token: token) else {
                            authError = PresenceGate.couldNotConfirm
                            return
                        }
                    } catch {
                        scanError = String(localized: "That is not a transfer code from Pizzini. On the new phone choose Transfer from my old phone and scan the code it shows.", comment: "Error on the old phone when the scanned QR code is not a transfer code")
                    }
                },
                onCancel: { scanning = false },
            )
        }
    }

    private var isBusy: Bool {
        switch flow.phase {
        case .connecting, .checking, .sending, .waitingForNewPhone, .grace, .erasing, .mayHaveCompleted, .handedOver: true
        default: false
        }
    }

    private var cancelButton: some View {
        Button(role: .cancel) { flow.cancel() } label: {
            Text(verbatim: String(localized: "Cancel", comment: "Cancel button during a device transfer"))
        }
    }

    private var intro: some View {
        VStack(spacing: 18) {
            Image(systemName: "iphone.gen3.radiowaves.left.and.right").font(.system(size: 56)).foregroundStyle(.tint)
            Text(verbatim: String(localized: "Move Pizzini to a new phone", comment: "Headline of the device transfer screen on the old phone"))
                .font(.title2.bold())
            VStack(alignment: .leading, spacing: 10) {
                Label(String(localized: "On the new phone, install Pizzini and choose Transfer from my old phone.", comment: "Step 1 of the device transfer instructions"), systemImage: "1.circle")
                Label(String(localized: "Scan the code it shows with this phone. The data goes straight from phone to phone over your local network, not over the internet.", comment: "Step 2 of the device transfer instructions"), systemImage: "2.circle")
                Label(String(localized: "When the new phone has everything, Pizzini on this phone is erased. Two phones must never share one identity.", comment: "Step 3 of the device transfer instructions"), systemImage: "3.circle")
            }
            .font(.subheadline)
            Label(String(localized: "Scan only the code shown on your own new phone, in front of you. Never scan a code someone sent you or showed you on a screen. Whoever's code you scan receives all your chats and your identity.", comment: "Warning on the old phone before it scans the transfer code"), systemImage: "exclamationmark.shield")
                .font(.footnote.weight(.semibold))
                .foregroundStyle(.orange)
            if let authError { Text(verbatim: authError).font(.footnote).foregroundStyle(.red) }
            if let scanError { Text(verbatim: scanError).font(.footnote).foregroundStyle(.red) }
            Button {
                Task { await authenticateAndScan() }
            } label: {
                Text(verbatim: String(localized: "Scan the code on the new phone", comment: "Button on the old phone that opens the camera to scan the transfer code"))
                    .font(.headline).frame(maxWidth: .infinity).padding().prominentLabelText()
            }
            .buttonStyle(.borderedProminent)
        }
    }

    private func authenticateAndScan() async {
        authError = nil
        scanError = nil
        do {
            presence = try await LockManager.shared.confirmPresence(
                reason: String(localized: "Confirm it is you before Pizzini moves to a new phone", comment: "Reason line in the Face ID or passcode prompt before a device transfer starts"),
            )
            scanning = true
        } catch LockManager.AuthError.cancelled {
            // stay on the intro
        } catch LockManager.AuthError.unavailable(let m) {
            authError = m
        } catch LockManager.AuthError.failed(let m) {
            authError = m
        } catch {
            authError = String(localized: "Could not confirm it is you.", comment: "Error when Face ID or passcode confirmation before a device transfer fails")
        }
    }
}

// MARK: - New phone (onboarding)

/// Onboarding, Transfer from my old phone. Shows the code, waits for the old
/// phone, imports. The listener lives only while this screen is open.
struct TransferFromOldPhoneView: View {
    /// `.transfer` (default) or `.linkedDevice`: this device becomes one more device of an account.
    var kind: SnapshotKind = .transfer
    let onFinished: () -> Void
    let onCancel: () -> Void
    @State private var flow = TransferReceiveFlow()

    private var isLinking: Bool { kind == .linkedDevice }

    private var phaseContent: some View {
        VStack(spacing: 20) {
            switch flow.phase {
            case .idle, .waiting:
                Text(verbatim: isLinking
                     ? String(localized: "On your main iPhone open Settings, then Linked devices, then Link a new device, and scan this code.", comment: "Instruction above the QR code on a device that is being linked to an existing account")
                     : String(localized: "On your old phone open Settings, then Transfer to a new phone, and scan this code.", comment: "Instruction above the transfer QR code on the new phone"))
                    .multilineTextAlignment(.center)
                if let text = flow.qrText { TransferQRCodeView(text: text).frame(maxWidth: 300) }
                Text(verbatim: String(localized: "Keep both phones unlocked, close together and on the same Wi-Fi. Nothing goes over the internet.", comment: "Hint below the transfer QR code"))
                    .font(.footnote).foregroundStyle(.secondary).multilineTextAlignment(.center)
            case .checking(let number):
                CheckNumberView(
                    number: number,
                    note: String(localized: "Your old phone must show this same number right now. If it shows another number or nothing, tap that the numbers are different.", comment: "Instruction under the check number on the new phone during a device transfer"),
                    confirmTitle: String(localized: "The numbers match", comment: "Button on the new phone during a device transfer to confirm both phones show the same number"),
                    onMatch: { flow.confirmCheckNumber() },
                    onDiffer: { flow.rejectCheckNumber() },
                )
            case .receiving(let progress):
                ProgressView(value: progress)
                Text(verbatim: String(localized: "Receiving your data. Do not close Pizzini.", comment: "Status on the new phone while data arrives during a device transfer"))
            case .importing:
                ProgressView()
                Text(verbatim: String(localized: "Checking and setting up your data.", comment: "Status on the new phone while the received data is verified and imported"))
            case .finished:
                Image(systemName: "checkmark.circle.fill").font(.system(size: 56)).foregroundStyle(.green)
                Text(verbatim: isLinking
                     ? String(localized: "This device is linked. Your contacts are here. Your main iPhone keeps working. Messages from your contacts reach this device once they have seen the update, which can take a moment.", comment: "Message on a device that was just linked to an existing account")
                     : String(localized: "Your chats and contacts are here. The old phone is being erased.", comment: "Message on the new phone after a successful device transfer"))
                    .multilineTextAlignment(.center)
                Button {
                    onFinished()
                } label: {
                    Text(verbatim: String(localized: "Continue", comment: "Button that continues onboarding after a successful device transfer or restore"))
                        .font(.headline).frame(maxWidth: .infinity).padding().prominentLabelText()
                }
                .buttonStyle(.borderedProminent)
            case .committedUnconfirmed:
                TransferInDoubtView(
                    role: .newPhone,
                    onErase: { flow.eraseThisPhone(); onCancel() },
                    onResolved: { flow.oldPhoneIsErased() },
                )
            case .failed(let failure):
                FailureView(failure: failure, retryTitle: String(localized: "Show a new code", comment: "Button on the new phone after a failed device transfer")) {
                    flow.start()
                }
            }
        }
    }

    var body: some View {
        NavigationStack {
            StepPage { phaseContent }
            .padding(.horizontal, PizziniStyle.page)
            .navigationTitle(Text(verbatim: isLinking
                ? String(localized: "Link to my iPhone", comment: "Title of the screen on a device that is being linked to an existing account")
                : String(localized: "Transfer from my old phone", comment: "Title of the device transfer screen on the new phone")))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                if flow.phase != .finished, flow.phase != .committedUnconfirmed {
                    ToolbarItem(placement: .cancellationAction) {
                        Button(String(localized: "Cancel", comment: "Cancel button on the device transfer screen of the new phone")) {
                            flow.cancel()
                            onCancel()
                        }
                    }
                }
            }
        }
        .interactiveDismissDisabled(true)
        .onAppear { flow.kind = kind; flow.start() }
        .onDisappear { flow.stop() }
    }
}

// MARK: - Restore (onboarding)

/// Onboarding, Restore from backup: pick the file, type the recovery key.
struct RestoreFromBackupView: View {
    let onFinished: () -> Void
    let onCancel: () -> Void
    @State private var flow = RestoreFlow()
    @State private var pickedURL: URL?
    @State private var showPicker = false
    @State private var keyText = ""
    @FocusState private var keyFocused: Bool

    private var restoreIsDone: Bool {
        if case .done = flow.phase { return true }
        return false
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    switch flow.phase {
                    case .done(let date):
                        VStack(spacing: 14) {
                            Image(systemName: "checkmark.circle.fill").font(.system(size: 56)).foregroundStyle(.green)
                            Text(verbatim: String(localized: "Restored the backup from \(date.formatted(date: .abbreviated, time: .shortened)).", comment: "Message after a backup was restored. The placeholder is the date and time the backup was made"))
                            Text(verbatim: String(localized: "Messages sent to you after that backup are not in it. Pizzini now renews the secure session with each of your contacts.", comment: "Note after a backup was restored: messages after the backup are lost and sessions are renewed"))
                                .font(.footnote).foregroundStyle(.secondary)
                            Button(action: onFinished) {
                                Text(verbatim: String(localized: "Continue", comment: "Button that continues onboarding after a successful device transfer or restore"))
                                    .font(.headline).frame(maxWidth: .infinity).padding().prominentLabelText()
                            }
                            .buttonStyle(.borderedProminent)
                        }
                        .frame(maxWidth: .infinity)
                    default:
                        form
                    }
                }
                .padding(24)
            }
            .navigationTitle(Text(verbatim: String(localized: "Restore from backup", comment: "Title of the screen where a backup is restored")))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                // A plain Bool condition: Xcode 26's ToolbarContentBuilder
                // rejects an `if case ... {} else {}` with an empty branch.
                if !restoreIsDone {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel", systemImage: "xmark", action: onCancel)
                            .compactToolbarLabel()
                            .disabled(flow.phase == .working)
                    }
                }
            }
            .fileImporter(isPresented: $showPicker, allowedContentTypes: [.data]) { result in
                if case .success(let url) = result { pickedURL = url; flow.reset() }
            }
        }
        .interactiveDismissDisabled(true)
    }

    @ViewBuilder
    private var form: some View {
        Text(verbatim: String(localized: "Choose your backup file and type the recovery key you wrote down when you turned backups on.", comment: "Instruction on the restore screen"))
        Button {
            showPicker = true
        } label: {
            Label(pickedURL?.lastPathComponent ?? String(localized: "Choose backup file", comment: "Button on the restore screen that opens the Files app to pick the backup file"), systemImage: "doc.badge.plus")
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .buttonStyle(.bordered)
        .disabled(flow.phase == .working)
        Text(verbatim: String(localized: "Recovery key", comment: "Label of the recovery key text field on the restore screen"))
            .font(.subheadline).foregroundStyle(.secondary)
        TextField(String(localized: "8 groups of 4 characters", comment: "Placeholder of the recovery key text field on the restore screen"), text: $keyText, axis: .vertical)
            .font(.title3.monospaced())
            .textInputAutocapitalization(.characters)
            .autocorrectionDisabled()
            .textContentType(.none)
            .lineLimit(2...4)
            .textFieldStyle(.roundedBorder)
            .focused($keyFocused)
            .disabled(flow.phase == .working)
        if case .failed(let failure) = flow.phase {
            Text(verbatim: failure.message).font(.footnote).foregroundStyle(failure == .listKeyWouldBeRenewed ? Color.primary : Color.red)
            if failure == .listKeyWouldBeRenewed, let pickedURL {
                // The decision the explanation above asks for. Choosing another file (or Cancel) is the other answer.
                Button(role: .destructive) {
                    flow.acceptNewListKey = true
                    Task { await flow.restore(from: pickedURL, recoveryKeyText: keyText) }
                } label: {
                    Text(verbatim: String(localized: "Restore this backup anyway", comment: "Button on the restore screen that restores a backup made before device keys although this makes a new device list key"))
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
            }
        }
        Button {
            guard let pickedURL else { return }
            keyFocused = false
            flow.acceptNewListKey = false
            Task { await flow.restore(from: pickedURL, recoveryKeyText: keyText) }
        } label: {
            HStack {
                if flow.phase == .working { ProgressView() }
                Text(verbatim: String(localized: "Restore", comment: "Button that restores the chosen backup"))
            }
            .font(.headline).frame(maxWidth: .infinity).padding().prominentLabelText()
        }
        .buttonStyle(.borderedProminent)
        .disabled(pickedURL == nil || keyText.trimmingCharacters(in: .whitespaces).isEmpty || flow.phase == .working)
    }
}
