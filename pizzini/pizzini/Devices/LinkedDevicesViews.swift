import SwiftUI

/// Settings row that opens the list of linked devices.
struct LinkedDevicesSection: View {
    @Bindable var store: ChatStore

    var body: some View {
        Section {
            NavigationLink {
                LinkedDevicesView(store: store)
            } label: {
                Label(String(localized: "Linked devices", comment: "Row in Settings that opens the list of devices linked to this Pizzini account"), systemImage: "ipad.and.iphone")
            }
        } footer: {
            Text(verbatim: String(localized: "Use Pizzini on more than one device. Every linked device can read your new messages until you remove it.", comment: "Footer under the Linked devices row in Settings"))
        }
    }
}

/// The devices of this account: names, when they were added, link and remove.
struct LinkedDevicesView: View {
    @Bindable var store: ChatStore
    @State private var confirmRemove: DeviceDirectory.OwnDevice?
    @State private var confirmRemoveAll = false
    @State private var removalResult: DeviceListPublishResult?
    @State private var linking = false
    @State private var confirmError: String?

    private var rows: [DeviceDirectory.OwnDevice] {
        if store.devices.ownDevices.isEmpty {
            return [.init(id: 1, name: ChatStore.defaultPrimaryName, addedAt: store.state.contacts.map(\.addedAt).min() ?? Date(), isLocal: true)]
        }
        return store.devices.ownDevices
    }

    var body: some View {
        List {
            if store.myDeviceID == 1, let report = store.restoreReport {
                RestoreReportSection(report: report) { store.dismissRestoreReport() }
            }
            Section {
                ForEach(rows, id: \.id) { d in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(verbatim: d.name).font(.body)
                            Text(verbatim: String(localized: "Added \(d.addedAt.formatted(date: .abbreviated, time: .omitted))", comment: "Subtitle of a linked device in the list. The placeholder is the date the device was added"))
                                .font(.footnote).foregroundStyle(.secondary)
                        }
                        Spacer()
                        if d.isLocal {
                            Text(verbatim: String(localized: "This device", comment: "Badge on the entry of the device you are holding in the list of linked devices"))
                                .font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                        } else if store.myDeviceID == 1 {
                            Button(role: .destructive) { confirmRemove = d } label: {
                                Text(verbatim: String(localized: "Remove", comment: "Button that removes a linked device from the account"))
                            }
                            .buttonStyle(.borderless)
                        }
                    }
                }
            } header: {
                Text(verbatim: String(localized: "Your devices", comment: "Header of the list of devices linked to this account"))
            } footer: {
                Text(verbatim: footer)
            }

            if store.myDeviceID == 1 {
                Section {
                    #if os(iOS)
                    // Linking starts with this device scanning the new
                    // device's QR code. The Mac build has no camera, so a
                    // Mac is linked FROM the iPhone and never links others
                    // (docs/MAC.md).
                    Button {
                        linking = true
                    } label: {
                        Label(String(localized: "Link a new device", comment: "Button that starts linking another device to this account"), systemImage: "plus.circle")
                    }
                    .disabled(!store.canLinkAnotherDevice)
                    #endif
                    if rows.count > 1 {
                        Button(role: .destructive) { confirmRemoveAll = true } label: {
                            Label(String(localized: "Remove all other devices", comment: "Button that removes every linked device except this one"), systemImage: "xmark.circle")
                        }
                    }
                } footer: {
                    if store.deviceIDsExhausted {
                        Text(verbatim: String(localized: "All device numbers of this identity are used, including those of devices you removed, and none is ever used twice. To link another device you need a new identity, which changes your safety number.", comment: "Footer shown when every device number of the account was used once and no further device can be linked"))
                    } else if !store.canLinkAnotherDevice {
                        Text(verbatim: String(localized: "An account can have up to 5 devices.", comment: "Footer shown when no further device can be linked"))
                    }
                }
            } else {
                Section {
                    Text(verbatim: String(localized: "This is a linked device. To remove it, remove it on your main iPhone.", comment: "Note on a linked device explaining that it can only be removed from the main device"))
                        .font(.footnote).foregroundStyle(.secondary)
                }
            }
        }
        .navigationTitle(Text(verbatim: String(localized: "Linked devices", comment: "Title of the screen listing the devices linked to this account")))
        .navigationBarTitleDisplayMode(.inline)
        .navigationDestination(isPresented: $linking) { LinkNewDeviceView(store: store) }
        .confirmationDialog(
            Text(verbatim: String(localized: "Remove this device?", comment: "Title of the confirmation before removing a linked device")),
            isPresented: Binding(get: { confirmRemove != nil }, set: { if !$0 { confirmRemove = nil } }),
            titleVisibility: .visible,
        ) {
            Button(String(localized: "Remove device", comment: "Destructive confirmation button that removes a linked device"), role: .destructive) {
                if let d = confirmRemove {
                    PresenceGate.live.perform(
                        reason: String(localized: "Confirm it is you before this device is removed", comment: "Reason line in the Face ID or passcode prompt before one linked device is removed"),
                        message: $confirmError,
                    ) { removalResult = store.removeLinkedDevice(d.id) }
                }
                confirmRemove = nil
            }
        } message: {
            Text(verbatim: String(localized: "It stops receiving your messages and erases itself the next time it connects.", comment: "Message of the confirmation before removing a linked device"))
        }
        .confirmationDialog(
            Text(verbatim: String(localized: "Remove all other devices?", comment: "Title of the confirmation before removing every linked device")),
            isPresented: $confirmRemoveAll,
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
        .alert(
            Text(verbatim: PresenceGate.couldNotConfirm),
            isPresented: Binding(get: { confirmError != nil }, set: { if !$0 { confirmError = nil } }),
        ) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(verbatim: confirmError ?? "")
        }
        .deviceRemovalNotice($removalResult)
    }

    private var footer: String {
        String(localized: "Every linked device can read your new messages and write as you until you remove it. Removing a device takes effect for each contact when they receive the new list. A removed device that stays offline keeps what it already received until it connects and erases itself.", comment: "Footer of the list of linked devices, the security note")
    }
}

/// Main device: link a new device. Face ID, scan the code the new device shows,
/// compare the number, copy the account over the local network.
struct LinkNewDeviceView: View {
    @Bindable var store: ChatStore
    @State private var flow = LinkSendFlow()
    @State private var name = ""
    @State private var includeHistory = false
    @State private var scanning = false
    @State private var scanError: String?
    @State private var authError: String?
    /// Fresh confirmation of the device owner, handed to the flow with the
    /// scanned code. Every start, the retry included, needs a new one.
    @State private var presence: PresenceToken?

    private var phaseContent: some View {
        VStack(spacing: 20) {
            switch flow.phase {
            case .idle: intro
            case .connecting:
                ProgressView() // spinner-ok: step of the optional device-linking flow, reachable only after the user started linking a second device; not shown at launch
                Text(verbatim: String(localized: "Connecting to the new device. Keep both devices unlocked and close together.", comment: "Status on the main device while it looks for the device that is being linked"))
                    .multilineTextAlignment(.center)
                Button(role: .cancel) { flow.cancel() } label: { Text(verbatim: String(localized: "Cancel", comment: "Cancel button while linking a device")) }
            case .checking(let number):
                CheckNumberView(
                    number: number,
                    note: String(localized: "The new device, in front of you, must show this same number right now.", comment: "Instruction under the check number on the main device while linking a device"),
                    confirmTitle: String(localized: "The numbers match", comment: "Button on the main device to confirm both devices show the same number"),
                    onMatch: { flow.confirmCheckNumber() },
                    onDiffer: { flow.rejectCheckNumber() },
                )
            case .sending(let progress):
                ProgressView(value: progress)
                Text(verbatim: String(localized: "Sending your account to the new device. Do not close Pizzini.", comment: "Status on the main device while the account is copied to a new linked device"))
                    .multilineTextAlignment(.center)
            case .waitingForNewDevice:
                ProgressView() // spinner-ok: step of the optional device-linking flow, reachable only after the user started linking a second device; not shown at launch
                Text(verbatim: String(localized: "Waiting for the new device to confirm.", comment: "Status on the main device while it waits for the new linked device to confirm"))
            case .finished:
                Image(systemName: "checkmark.circle.fill").font(.system(size: 56)).foregroundStyle(.green)
                Text(verbatim: String(localized: "The device is linked. Your contacts are being told about it.", comment: "Message on the main device after a device was linked"))
                    .multilineTextAlignment(.center)
            case .failed(let failure):
                FailureView(failure: failure, retryTitle: String(localized: "Try again", comment: "Button after a failed device link")) {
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
        .navigationTitle(Text(verbatim: String(localized: "Link a new device", comment: "Title of the screen on the main device for linking a new device")))
        .navigationBarTitleDisplayMode(.inline)
        .onAppear { if name.isEmpty { name = store.suggestedLinkedDeviceName() } }
        .onDisappear { flow.cancel() }
        .fullScreenCover(isPresented: $scanning) {
            QRScannerView(
                onScanned: { text in
                    scanning = false
                    do {
                        let payload = try TransferQRPayload.parse(text)
                        guard let token = presence,
                              flow.start(scanned: payload, token: token, name: name.trimmingCharacters(in: .whitespacesAndNewlines), historyDays: includeHistory ? 30 : nil) else {
                            authError = PresenceGate.couldNotConfirm
                            return
                        }
                    } catch {
                        scanError = String(localized: "That is not a code from Pizzini. On the new device choose Link to my iPhone and scan the code it shows.", comment: "Error on the main device when the scanned QR code is not a linking code")
                    }
                },
                onCancel: { scanning = false },
            )
        }
    }

    private var intro: some View {
        VStack(spacing: 18) {
            Image(systemName: "ipad.and.iphone").font(.system(size: 56)).foregroundStyle(.tint)
            Text(verbatim: String(localized: "Use Pizzini on another device", comment: "Headline of the screen for linking a new device"))
                .font(.title2.bold())
            VStack(alignment: .leading, spacing: 10) {
                Label(String(localized: "On the new device, install Pizzini and choose Link to my iPhone.", comment: "Step 1 of the instructions for linking a device"), systemImage: "1.circle")
                Label(String(localized: "Scan the code it shows with this iPhone. Your account goes straight from device to device over your local network, not over the internet.", comment: "Step 2 of the instructions for linking a device"), systemImage: "2.circle")
                Label(String(localized: "Both devices keep working. Contacts send each message to every device.", comment: "Step 3 of the instructions for linking a device"), systemImage: "3.circle")
            }
            .font(.subheadline)
            TextField(String(localized: "Name of the new device", comment: "Placeholder of the field for naming a linked device"), text: $name)
                .textFieldStyle(.roundedBorder)
            Toggle(isOn: $includeHistory) {
                Text(verbatim: String(localized: "Also copy the text of the last 30 days", comment: "Switch when linking a device: copy recent text messages to the new device (attachments are never copied)"))
            }
            Label(String(localized: "Scan only the code shown on your own new device, in front of you. Whoever's code you scan can read your new messages and write as you until you remove the device.", comment: "Warning on the main device before it scans the linking code"), systemImage: "exclamationmark.shield")
                .font(.footnote.weight(.semibold))
                .foregroundStyle(.orange)
            if !store.hasRelaySupportingLinkedDevices {
                Text(verbatim: String(localized: "None of your relays has confirmed support for linked devices yet. Linking is still possible; messages reach the new device once a relay supports it.", comment: "Warning when no connected relay is known to support linked devices"))
                    .font(.footnote).foregroundStyle(.secondary)
            }
            if let authError { Text(verbatim: authError).font(.footnote).foregroundStyle(.red) }
            if let scanError { Text(verbatim: scanError).font(.footnote).foregroundStyle(.red) }
            Button {
                Task { await authenticateAndScan() }
            } label: {
                Text(verbatim: String(localized: "Scan the code on the new device", comment: "Button on the main device that opens the camera to scan the linking code"))
                    .font(.headline).frame(maxWidth: .infinity).padding().prominentLabelText()
            }
            .buttonStyle(.borderedProminent)
            .disabled(name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        }
    }

    private func authenticateAndScan() async {
        authError = nil
        scanError = nil
        do {
            presence = try await LockManager.shared.confirmPresence(
                reason: String(localized: "Confirm it is you before another device is linked", comment: "Reason line in the Face ID or passcode prompt before a device is linked"),
            )
            scanning = true
        } catch LockManager.AuthError.cancelled {
        } catch LockManager.AuthError.unavailable(let m) {
            authError = m
        } catch LockManager.AuthError.failed(let m) {
            authError = m
        } catch {
            authError = String(localized: "Could not confirm it is you.", comment: "Error when Face ID or passcode confirmation before linking a device fails")
        }
    }
}

/// After a restore the main device republishes only the devices that answered while it waited: this says which stayed
/// and which have to be linked again.
struct RestoreReportSection: View {
    let report: RestoreReport
    let dismiss: () -> Void

    private func names(_ ids: [UInt8]) -> String {
        ids.map { ChatStore.defaultDeviceName($0) }.formatted(.list(type: .and))
    }

    var body: some View {
        Section {
            if !report.kept.isEmpty {
                Text(verbatim: String(localized: "Still linked: \(names(report.kept)). They answered while your account was being restored.", comment: "Notice on the linked devices screen after a backup was restored. The placeholder is the list of device names that stay on the account"))
            }
            if !report.dropped.isEmpty {
                Text(verbatim: String(localized: "Removed: \(names(report.dropped)). They did not answer in time, so they were taken off your account. Link them again if you still use them.", comment: "Notice on the linked devices screen after a backup was restored. The placeholder is the list of device names that were taken off the account"))
            }
            Text(verbatim: String(localized: "Check that you know every device that stayed. Remove any you do not recognize.", comment: "Notice on the linked devices screen after a backup was restored"))
            Button(String(localized: "Dismiss", comment: "Button that closes the notice about the devices after a restore")) { dismiss() }
        } header: {
            Text(verbatim: String(localized: "After restoring your backup", comment: "Header of the notice on the linked devices screen after a backup was restored"))
        }
    }
}
