import CoreImage.CIFilterBuiltins
import SwiftUI
import UniformTypeIdentifiers

/// QR image for a string (the transfer code). Rendered in black on white with a
/// quiet zone so any camera reads it.
struct TransferQRCodeView: View {
    let text: String

    var body: some View {
        if let image = Self.render(text) {
            Image(uiImage: image)
                .interpolation(.none)
                .resizable()
                .scaledToFit()
                .padding(10)
                .background(Color.white)
                .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                .accessibilityLabel(Text(verbatim: String(localized: "Transfer code for your old phone", comment: "VoiceOver label of the QR code that the new phone shows during a device transfer")))
        }
    }

    static func render(_ text: String) -> UIImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage else { return nil }
        let scaled = output.transformed(by: CGAffineTransform(scaleX: 8, y: 8))
        guard let cg = CIContext().createCGImage(scaled, from: scaled.extent) else { return nil }
        return UIImage(cgImage: cg)
    }
}

// MARK: - Settings section

/// The "Backup and transfer" section of Settings. Four rows, in this order:
/// Transfer to a new phone, Create backup now, Backup reminder, Recovery key.
struct BackupAndTransferSection: View {
    @Bindable var store: ChatStore
    @State private var manager = BackupManager.shared
    @State private var showSetup = false
    @State private var working = false
    @State private var exportDocument: BackupFileDocument?
    @State private var showExporter = false
    @State private var errorText: String?
    @State private var savedNotice = false

    var body: some View {
        Section {
            NavigationLink {
                TransferToNewPhoneView(store: store)
            } label: {
                Label(String(localized: "Transfer to a new phone", comment: "Row in Settings that starts moving Pizzini to a new phone"), systemImage: "iphone.gen3.radiowaves.left.and.right")
            }

            Button {
                createBackup()
            } label: {
                HStack {
                    Label(String(localized: "Create backup now", comment: "Row in Settings that creates an encrypted backup file"), systemImage: "externaldrive.badge.plus")
                    Spacer()
                    if working { ProgressView() }
                }
            }
            .disabled(working)

            if manager.isEnabled {
                LabeledContent(
                    String(localized: "Last backup", comment: "Row in Settings: when the last encrypted backup was made"),
                    value: manager.lastBackupAt.map { $0.formatted(date: .abbreviated, time: .shortened) }
                        ?? String(localized: "Never", comment: "Value of the Last backup row when no backup was made yet"),
                )
                Picker(selection: $manager.reminder) {
                    ForEach(BackupReminder.allCases) { r in Text(verbatim: r.title).tag(r) }
                } label: {
                    Label(String(localized: "Backup reminder", comment: "Row in Settings: how often the app reminds you to make a backup"), systemImage: "bell.badge")
                }
            }

            NavigationLink {
                RecoveryKeyScreen(manager: manager)
            } label: {
                HStack {
                    Label(String(localized: "Recovery key", comment: "Row in Settings that opens the recovery key screen of the encrypted backup"), systemImage: "key")
                    Spacer(minLength: 8)
                    Text(verbatim: manager.isEnabled
                         ? String(localized: "On", comment: "Value of the Recovery key row when encrypted backups are turned on")
                         : String(localized: "Off", comment: "Value of the Recovery key row when encrypted backups are turned off"))
                        .foregroundStyle(.secondary)
                }
            }
        } header: {
            Text(verbatim: String(localized: "Backup and transfer", comment: "Section header in Settings for moving to a new phone and for encrypted backups"))
        } footer: {
            VStack(alignment: .leading, spacing: 6) {
                Text(verbatim: String(localized: "A backup is one encrypted file that you save with the Files app, for example on a USB drive. Pizzini never uploads it anywhere. You need the recovery key to open it.", comment: "Footer under the backup rows in Settings"))
                if let errorText { Text(verbatim: errorText).foregroundStyle(.red) }
                if savedNotice {
                    Text(verbatim: String(localized: "Backup saved.", comment: "Confirmation shown in Settings after a backup file was saved"))
                }
            }
        }
        .sheet(isPresented: $showSetup) {
            RecoveryKeySetupView(manager: manager) { createBackupAfterSetup() }
        }
        .fileExporter(
            isPresented: $showExporter,
            document: exportDocument,
            contentType: .data,
            defaultFilename: exportDocument?.url.lastPathComponent ?? "Pizzini-backup.pzbackup",
        ) { result in
            if case .success = result {
                manager.markBackupCompleted()
                savedNotice = true
            }
            cleanupExport()
        }
        // Closing the picker without saving: the temporary file must go too.
        .onChange(of: showExporter) { _, isShown in
            if !isShown { cleanupExport() }
        }
    }

    private func createBackup() {
        errorText = nil
        savedNotice = false
        guard manager.isEnabled else { showSetup = true; return }
        working = true
        Task {
            defer { working = false }
            do {
                let url = try await manager.createBackupFile()
                exportDocument = BackupFileDocument(url: url)
                showExporter = true
            } catch {
                errorText = String(localized: "The backup could not be created. Nothing was saved.", comment: "Error shown in Settings when creating a backup fails")
            }
        }
    }

    private func createBackupAfterSetup() {
        showSetup = false
        // Give the sheet time to close before the file picker opens.
        Task {
            try? await Task.sleep(nanoseconds: 500_000_000)
            createBackup()
        }
    }

    private func cleanupExport() {
        if let url = exportDocument?.url { manager.discard(url) }
        exportDocument = nil
    }
}

// MARK: - Recovery key

/// Shows the new recovery key once, asks for three of its groups back and then
/// turns the backups on. The key is never written anywhere by this screen.
struct RecoveryKeySetupView: View {
    let manager: BackupManager
    let onEnabled: () -> Void
    @Environment(\.dismiss) private var dismiss

    private enum Step { case show, confirm, enabling }
    @State private var key = RecoveryKey.generate()
    @State private var step: Step = .show
    @State private var positions = RecoveryKey.confirmationPositions()
    @State private var answers: [Int: String] = [:]
    @State private var errorText: String?

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    switch step {
                    case .show: showStep
                    case .confirm, .enabling: confirmStep
                    }
                }
                .padding(20)
            }
            .navigationTitle(Text(verbatim: String(localized: "Recovery key", comment: "Title of the screen that shows the recovery key of the encrypted backup")))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(String(localized: "Cancel", comment: "Button that closes the recovery key screen without turning backups on")) { dismiss() }
                        .disabled(step == .enabling)
                }
            }
        }
        .interactiveDismissDisabled(true)
    }

    private var showStep: some View {
        VStack(alignment: .leading, spacing: 18) {
            Text(verbatim: String(localized: "Write this key down on paper. Pizzini shows it only once and does not store it. Without it nobody can open your backups, and nobody can recover it for you.", comment: "Explanation above the recovery key"))
                .font(.body)
            LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible())], spacing: 12) {
                ForEach(Array(key.groups.enumerated()), id: \.offset) { index, group in
                    HStack(spacing: 8) {
                        Text(verbatim: "\(index + 1)")
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                            .frame(width: 16, alignment: .trailing)
                        Text(verbatim: group)
                            .font(.title2.monospaced().weight(.semibold))
                    }
                    .accessibilityElement(children: .ignore)
                    .accessibilityLabel(Text(verbatim: String(localized: "Group \(index + 1): \(group.map(String.init).joined(separator: " "))", comment: "VoiceOver label of one group of four characters of the recovery key. First placeholder: position, second: the characters separated by spaces")))
                }
            }
            .padding(16)
            .frame(maxWidth: .infinity)
            .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            Text(verbatim: String(localized: "Keep it somewhere safe and separate from the backup file. Anyone who has both can read the backup.", comment: "Warning below the recovery key"))
                .font(.footnote)
                .foregroundStyle(.secondary)
            Button {
                step = .confirm
            } label: {
                Text(verbatim: String(localized: "I wrote it down", comment: "Button below the recovery key"))
                    .font(.headline)
                    .frame(maxWidth: .infinity)
                    .padding()
                    .prominentLabelText()
            }
            .buttonStyle(.borderedProminent)
        }
    }

    private var confirmStep: some View {
        VStack(alignment: .leading, spacing: 18) {
            Text(verbatim: String(localized: "To make sure you wrote it down correctly, type these three groups.", comment: "Instruction above the three recovery key groups the user must type again"))
            ForEach(positions, id: \.self) { p in
                VStack(alignment: .leading, spacing: 4) {
                    Text(verbatim: String(localized: "Group \(p + 1)", comment: "Label of a text field in which the user types one group of the recovery key. The placeholder is the position, 1 to 8"))
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    TextField("", text: Binding(get: { answers[p] ?? "" }, set: { answers[p] = $0 }))
                        .font(.title3.monospaced())
                        .textInputAutocapitalization(.characters)
                        .autocorrectionDisabled()
                        .textFieldStyle(.roundedBorder)
                        .disabled(step == .enabling)
                }
            }
            if let errorText {
                Text(verbatim: errorText).font(.footnote).foregroundStyle(.red)
            }
            Button {
                Task { await enable() }
            } label: {
                HStack {
                    if step == .enabling { ProgressView() }
                    Text(verbatim: String(localized: "Turn on backups", comment: "Button that turns on encrypted backups after the recovery key was confirmed"))
                }
                .font(.headline)
                .frame(maxWidth: .infinity)
                .padding()
                .prominentLabelText()
            }
            .buttonStyle(.borderedProminent)
            .disabled(!allCorrect || step == .enabling)
            Button {
                step = .show
            } label: {
                Text(verbatim: String(localized: "Show the key again", comment: "Button on the recovery key confirmation step that goes back to the key"))
                    .frame(maxWidth: .infinity)
            }
            .disabled(step == .enabling)
        }
    }

    private var allCorrect: Bool {
        positions.allSatisfy { key.confirms(group: $0, input: answers[$0] ?? "") }
    }

    private func enable() async {
        guard allCorrect else { return }
        step = .enabling
        errorText = nil
        do {
            try await manager.enable(with: key)
            dismiss()
            onEnabled()
        } catch {
            step = .confirm
            errorText = String(localized: "Backups could not be turned on. Try again.", comment: "Error when turning on encrypted backups fails")
        }
    }
}

/// Settings, Recovery key: what the key is, and a way to make a new one.
struct RecoveryKeyScreen: View {
    let manager: BackupManager
    @State private var showSetup = false
    @State private var confirmNew = false

    var body: some View {
        Form {
            Section {
                Text(verbatim: manager.isEnabled
                     ? String(localized: "Encrypted backups are on. Pizzini keeps a key derived from your recovery key on this phone so it can make new backups, but never the recovery key itself. You need the recovery key to restore a backup on a new phone.", comment: "Explanation on the recovery key screen when backups are on")
                     : String(localized: "Encrypted backups are off. Turning them on creates a recovery key that you write down.", comment: "Explanation on the recovery key screen when backups are off"))
            }
            Section {
                Button {
                    if manager.isEnabled { confirmNew = true } else { showSetup = true }
                } label: {
                    Text(verbatim: manager.isEnabled
                         ? String(localized: "Make a new recovery key", comment: "Button on the recovery key screen that replaces the recovery key")
                         : String(localized: "Turn on encrypted backups", comment: "Button on the recovery key screen that turns on backups"))
                }
                if manager.isEnabled {
                    Button(role: .destructive) {
                        manager.disable()
                    } label: {
                        Text(verbatim: String(localized: "Turn off backups", comment: "Button on the recovery key screen that turns off backups and forgets the key on this phone"))
                    }
                }
            } footer: {
                Text(verbatim: String(localized: "A new recovery key does not open backups you made before. Those stay locked with the old key, so keep the old key until you no longer need them.", comment: "Footer on the recovery key screen explaining that a new key invalidates older backups"))
            }
        }
        .navigationTitle(Text(verbatim: String(localized: "Recovery key", comment: "Title of the recovery key screen in Settings")))
        .navigationBarTitleDisplayMode(.inline)
        .confirmationDialog(
            String(localized: "Make a new recovery key?", comment: "Title of the confirmation before the recovery key is replaced"),
            isPresented: $confirmNew,
            titleVisibility: .visible,
        ) {
            Button(String(localized: "Make a new key", comment: "Confirm button that replaces the recovery key"), role: .destructive) { showSetup = true }
            Button(String(localized: "Cancel", comment: "Cancel button of the confirmation before the recovery key is replaced"), role: .cancel) {}
        } message: {
            Text(verbatim: String(localized: "Backups you made with the old key cannot be opened with the new one. Keep the old key if you still need them.", comment: "Message of the confirmation before the recovery key is replaced"))
        }
        .sheet(isPresented: $showSetup) {
            RecoveryKeySetupView(manager: manager) {}
        }
    }
}
