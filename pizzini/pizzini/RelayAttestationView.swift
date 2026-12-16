import PizziniCryptoCore
import SwiftUI

/// Shows the running relay's self-attestation (binary
/// SHA-256, git commit SHA, dirty bit, crate version) so users
/// can verify which build is actually serving them.
///
/// The trust chain works like this:
///
///   1. The relay code is open (this repo).
///   2. A reproducible-build script (`scripts/build-relay-release.sh`)
///      compiles a deterministic binary from a clean git checkout
///      and prints its SHA-256 + commit SHA.
///   3. The operator publishes that pair in a signed transparency
///      log entry alongside every deploy.
///   4. The relay computes its own SHA-256 at startup (over the
///      bytes of `/proc/self/exe`) and returns it via the
///      STATUS_RESPONSE frame.
///   5. This view shows the relay's reported values; the user (or
///      an auditor) compares them against the operator-published
///      log entry. Mismatch → either a stale published entry
///      (operator missed a redeploy) or a tampered binary.
///
/// Step 5 is the user-facing side; the in-band comparison against
/// a fetched transparency log is on the roadmap.
struct RelayAttestationView: View {
    @Environment(\.colorScheme) private var scheme
    @Bindable var store: ChatStore

    var body: some View {
        List {
            switch store.relayState {
            case .connected:
                if let status = store.relayStatus {
                    statusSection(status)
                } else {
                    Section {
                        loadingRow
                    } footer: {
                        Text("The relay hasn't responded to our STATUS_REQUEST yet. This usually resolves within a few seconds of connecting.")
                    }
                }
            case let .connectingToTor(progress):
                Section {
                    Label("Connecting to Tor… \(progress)%", systemImage: "hourglass")
                        .foregroundStyle(.secondary)
                }
            case .connecting:
                Section {
                    Label("Connecting to relay…", systemImage: "hourglass")
                        .foregroundStyle(.secondary)
                }
            case .idle, .failed:
                Section {
                    Label("Relay is offline", systemImage: "exclamationmark.triangle")
                        .foregroundStyle(PizziniStyle.warningForeground(in: scheme))
                } footer: {
                    Text("Attestation information is only available while the app is connected to the relay.")
                }
            }
            explainerSection
        }
        .navigationTitle("Relay attestation")
        .navigationBarTitleDisplayMode(.inline)
    }

    @ViewBuilder
    private func statusSection(_ status: RelayStatus) -> some View {
        Section {
            attestRow(label: "Crate version", value: status.crateVersion)
            attestRow(label: "Protocol", value: "v\(status.protocolVersion)")
            attestRow(label: "Build state", value: buildStateLabel(status.gitDirty))
        } header: {
            Text("Running build")
        }

        Section {
            attestRow(label: "Commit", value: status.gitSha, copyable: true)
        } header: {
            Text("Source commit")
        } footer: {
            Text("Compare this SHA against the git tag in the transparency log for the operator's last announced deploy.")
        }

        Section {
            attestRow(label: "SHA-256", value: hex(status.binarySha256), copyable: true, monospaced: true)
        } header: {
            Text("Binary digest")
        } footer: {
            Text("Should match the value `sha256sum` reports for the operator-published `pizzini-relay` artifact. A mismatch means the running binary differs from every build the operator signed into the log.")
        }

        transparencyLogSection(reportedSha256: hex(status.binarySha256))
    }

    /// UI: green/red badge for "running binary
    /// SHA appears in the operator-signed transparency log,"
    /// plus a manual refresh button + last-fetched timestamp +
    /// error surfacing.
    @ViewBuilder
    private func transparencyLogSection(reportedSha256 sha: String) -> some View {
        let keyConfigured = TransparencyLogConfig.operatorVerifyKey != nil
        let urlConfigured = TransparencyLogConfig.logURL != nil

        if !keyConfigured {
            Section {
                HStack(spacing: 10) {
                    Image(systemName: "questionmark.circle")
                        .foregroundStyle(.secondary)
                    Text("Transparency log not configured for this build.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            } header: {
                Text("Matches a signed build", comment: "Section title on the Relay attestation screen, above the result of comparing the relay's reported program with the operator's signed log")
            } footer: {
                Text("This build of the iOS app doesn't include an operator verify key, so the binary digest above is informational only. Re-flash with TransparencyLogConfig.operatorVerifyKeyBase64 set to enable in-band verification.")
            }
        } else {
            Section {
                statusRow(reportedSha256: sha)
                if urlConfigured {
                    refreshControlRow
                }
                if let err = store.transparencyLogError {
                    errorRow(err)
                }
            } header: {
                Text("Matches a signed build", comment: "Section title on the Relay attestation screen, above the result of comparing the relay's reported program with the operator's signed log")
            } footer: {
                statusFooter(reportedSha256: sha, urlConfigured: urlConfigured)
            }
        }
    }

    /// The single primary line, driven by the connection-layer
    /// `relayAttestationVerdict` (computed on every reconnect, not
    /// lazily here). Four states — and crucially "could not verify"
    /// is amber+warning, NOT a neutral grey "not loaded yet": an
    /// adversary who simply blocks the log fetch must not be able to
    /// present an unverifiable relay as if it were merely awaiting a
    /// first fetch. The amber state is coupled to the same
    /// `.unverifiable` verdict that stays warning-only in
    /// `ChatStore`; only a program the operator revoked (and a built-in
    /// relay that has not answered) is removed from outbound fanout.
    @ViewBuilder
    private func statusRow(reportedSha256 sha: String) -> some View {
        switch store.relayAttestationVerdict {
        case .verified:
            HStack(spacing: 10) {
                Image(systemName: "info.circle").foregroundStyle(.secondary)
                Text("The relay itself reports a build the operator signed into the log.", comment: "Status line on the Relay attestation screen when the relay's self-reported program is in the operator's signed log")
                    .font(.caption)
            }
        case .mismatch:
            HStack(spacing: 10) {
                Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(PizziniStyle.warningForeground(in: scheme))
                Text("This relay runs a build this app version does not know. Update the app.", comment: "Status line on the Relay attestation screen when the relay's reported program is not in the signed log. Sending continues")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(PizziniStyle.warningForeground(in: scheme))
            }
        case .revoked:
            HStack(spacing: 10) {
                Image(systemName: "xmark.shield.fill").foregroundStyle(.red)
                Text("The operator withdrew the build this relay runs.", comment: "Status line on the Relay attestation screen when the operator revoked the relay's program. Sending through this relay stops")
                    .font(.caption.weight(.semibold))
            }
        case .unverifiable:
            HStack(spacing: 10) {
                Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(PizziniStyle.warningForeground(in: scheme))
                Text("Could not verify this relay — the transparency log is unavailable.")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(PizziniStyle.warningForeground(in: scheme))
            }
        case .notEvaluated:
            HStack(spacing: 10) {
                Image(systemName: "hourglass").foregroundStyle(.secondary)
                Text("Verifying this relay against the transparency log…")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    /// Manual refresh + last-fetched timestamp. Single row so the
    /// section stays compact.
    private var refreshControlRow: some View {
        HStack(spacing: 10) {
            Button {
                store.refreshTransparencyLog(reason: .manual)
            } label: {
                Label("Refresh log", systemImage: "arrow.clockwise")
                    .font(.caption)
            }
            .buttonStyle(.plain)
            Spacer(minLength: 0)
            if let last = store.transparencyLogLastFetched {
                Text("Fetched \(Self.relativeTime.localizedString(for: last, relativeTo: Date()))")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
        }
    }

    /// One-line summary of the latest fetch error. Uses
    /// `caption2` so the error doesn't dominate the section.
    private func errorRow(_ err: TransparencyLog.FetchError) -> some View {
        HStack(spacing: 10) {
            Image(systemName: "exclamationmark.triangle")
                .foregroundStyle(PizziniStyle.warningForeground(in: scheme))
            Text(Self.errorMessage(err))
                .font(.caption2)
                .foregroundStyle(PizziniStyle.warningForeground(in: scheme))
        }
    }

    private func statusFooter(reportedSha256 sha: String, urlConfigured: Bool) -> Text {
        switch store.relayAttestationVerdict {
        case .verified:
            return Text("The relay itself reports a binary SHA-256 that the operator signed into the public transparency log, and the operator has not withdrawn it. No independent audit has taken place. A compromised relay host can report a genuine hash while running modified code, and tamper-proof attestation needs hardware support that is not shipped. A match also does not mean this is the newest build.", comment: "Footer on the Relay attestation screen under a matching result")
        case .mismatch:
            return Text("The running binary's SHA-256 does not appear in the operator's signed transparency log. Most often the relay is newer than this app, so updating the app usually clears this. A modified program would look the same. Pizzini keeps sending and stops only for a build the operator has withdrawn.", comment: "Footer on the Relay attestation screen under a mismatch result")
        case .revoked:
            return Text("The operator withdrew the binary this relay reports with a signed entry in the transparency log. Pizzini blocks new outgoing traffic through a relay that runs a withdrawn build.", comment: "Footer on the Relay attestation screen under a revoked result")
        case .unverifiable:
            if urlConfigured {
                return Text("The transparency log could not be verified: the fetch failed, was blocked, or returned no signed entries. Until it loads, this relay's binary cannot be checked against the builds the operator signed into the log. Tap Refresh log to retry.")
            } else {
                return Text("No log URL configured. Set TransparencyLogConfig.logURLString to enable automatic fetching. Without it, this relay's binary cannot be verified.")
            }
        case .notEvaluated:
            return Text("Verification runs automatically on every reconnect. Both signatures of each log entry (Ed25519 and SLH-DSA) are checked against the operator's pinned public keys.")
        }
    }

    /// Human-readable message for each fetch-error case. Kept
    /// short so the inline `caption2` row stays readable on the
    /// narrowest iPhone width.
    private static func errorMessage(_ err: TransparencyLog.FetchError) -> String {
        switch err {
        case .urlNotConfigured: return String(localized: "Log URL not configured.", comment: "Error line on the Relay attestation screen")
        case .http(let detail): return String(localized: "Fetch failed: \(detail).", comment: "Error line on the Relay attestation screen. The placeholder is a technical error description")
        case .empty: return String(localized: "Fetched log was empty or had no valid entries.", comment: "Error line on the Relay attestation screen")
        case .rollback: return String(localized: "Fetched log is older than the cached one — refusing (possible attack).", comment: "Error line on the Relay attestation screen")
        case .cache(let detail): return String(localized: "Cache write failed: \(detail).", comment: "Error line on the Relay attestation screen. The placeholder is a technical error description")
        }
    }

    private static let relativeTime: RelativeDateTimeFormatter = {
        let f = RelativeDateTimeFormatter()
        f.unitsStyle = .abbreviated
        return f
    }()

    private func buildStateLabel(_ dirty: UInt8) -> String {
        switch dirty {
        case 0: return String(localized: "Clean (reproducible-build eligible)", comment: "Value of the Build state row on the Relay attestation screen")
        case 1: return String(localized: "Dirty (dev build — do not deploy)", comment: "Value of the Build state row on the Relay attestation screen")
        case 2: return String(localized: "Unknown (built outside a git checkout)", comment: "Value of the Build state row on the Relay attestation screen")
        default: return String(localized: "Unrecognized (\(dirty))", comment: "Value of the Build state row on the Relay attestation screen. The placeholder is a numeric code")
        }
    }

    private var loadingRow: some View {
        HStack(spacing: 10) {
            ProgressView()
            Text("Requesting attestation…")
                .foregroundStyle(.secondary)
        }
    }

    private var explainerSection: some View {
        Section {
            VStack(alignment: .leading, spacing: 8) {
                Text("How this works")
                    .font(.subheadline.weight(.semibold))
                Text(
                    """
                    The relay reports the SHA-256 of its own binary every time \
                    this app connects. The operator publishes a signed log of \
                    every deploy listing the matching SHA. If the relay's \
                    reported SHA isn't in that log, the binary on the server \
                    differs from any source you can audit.
                    """
                )
                .font(.caption)
                .foregroundStyle(.secondary)
            }
        }
    }

    private func attestRow(
        label: LocalizedStringKey,
        value: String,
        copyable: Bool = false,
        monospaced: Bool = false,
    ) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Text(label)
                .foregroundStyle(.secondary)
                .frame(minWidth: 90, alignment: .leading)
            Text(value)
                .font(monospaced ? .caption.monospaced() : .body)
                .multilineTextAlignment(.leading)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
            if copyable {
                Button {
                    #if os(iOS)
                    UIPasteboard.general.setItems(
                        [[UIPasteboard.typeAutomatic: value]],
                        options: [
                            .localOnly: true,
                            .expirationDate: Date().addingTimeInterval(60),
                        ],
                    )
                    #else
                    PlatformPasteboard.writeLocalOnly(value, expiringAfter: 60)
                    #endif
                } label: {
                    Image(systemName: "doc.on.doc")
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Copy \(label)")
            }
        }
        .padding(.vertical, 2)
    }

    private func hex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }
}
