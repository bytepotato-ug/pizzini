#if os(iOS)
import Foundation
import Testing
import UIKit
@testable import pizzini

@MainActor
@Suite("Screen capture protection")
struct CaptureShieldCoverageTests {
    @Test("a probe image that cannot be read counts as a leak")
    func unreadableProbe() {
        #expect(SecureScreenshotProbe.showsLeak(image: UIImage(), threshold: 0.10))
    }

    /// A sheet is presented above the shield of the view that opened it, so
    /// each one showing contact, relay or key data carries its own.
    @Test("sheets with contact, relay or key data are shielded", arguments: [
        ("ContentView.swift", "SettingsView(store: store)\n                }\n                .screenCaptureShielded()"),
        ("GroupSettingsView.swift", "AddMemberSheet("), ("GroupSettingsView.swift", "RenameGroupSheet("),
        ("ContactsListView.swift", "NewGroupSheet(store"), ("ChatView.swift", "SafetyNumberView(store"),
        ("ChatView.swift", "Button(\"Done\") { repairCode = nil }"), ("Backup/BackupViews.swift", "RecoveryKeySetupView(manager"),
        ("OnboardingView.swift", "switch sheet {"),
    ])
    func shielded(file: String, marker: String) throws {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("pizzini/\(file)")
        let source = try String(contentsOf: url, encoding: .utf8)
        var rest = source[...]
        var found = 0
        while let hit = rest.range(of: marker) {
            found += 1
            // Up to the next presentation, so a neighbour's shield does not count.
            let end = [".sheet(", ".fullScreenCover(", ".alert("]
                .compactMap { source.range(of: $0, range: hit.upperBound..<source.endIndex)?.lowerBound }
                .min() ?? source.endIndex
            #expect(source[hit.lowerBound..<end].contains(".screenCaptureShielded()"), "\(file): \(marker)")
            rest = rest[hit.upperBound...]
        }
        #expect(found > 0, "\(file): \(marker) is gone")
    }
}
#endif
