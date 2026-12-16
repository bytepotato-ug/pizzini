import Foundation
import Testing
@testable import pizzini

/// The App Group plist must not carry the exact second of the last foreground.
@Suite("Activity epoch bucket")
struct EpochBucketTests {
    @Test("An instant is written as the start of its 30 s bucket")
    func vectors() {
        #expect(SharedAppGroup.activeEpochBucket(now: 1_700_000_029) == 1_700_000_010)
        #expect(SharedAppGroup.activeEpochBucket(now: 1_700_000_010) == 1_700_000_010)
        #expect(SharedAppGroup.activeEpochBucket(now: 1_700_000_039.9) == 1_700_000_010)
        #expect(SharedAppGroup.activeEpochBucket(now: 1_700_000_040) == 1_700_000_040)
    }

    @Test("The stored value is a multiple of 30 and never later than the activity")
    func alwaysBucketed() {
        for offset in stride(from: 0.0, to: 120.0, by: 0.7) {
            let now = 1_700_000_000 + offset
            let stored = SharedAppGroup.activeEpochBucket(now: now)
            #expect(stored.truncatingRemainder(dividingBy: 30) == 0)
            #expect(stored <= now && now - stored < 30)
        }
    }

    @Test("With window 60 the NSE suppresses at ...069 and not at ...070 for the stored ...010")
    func nseVectors() {
        #expect(SharedAppGroup.mainAppActiveWindow == 60)
        #expect(SharedAppGroup.mainAppRecentlyActive(epoch: 1_700_000_010, now: 1_700_000_069))
        #expect(!SharedAppGroup.mainAppRecentlyActive(epoch: 1_700_000_010, now: 1_700_000_070))
        #expect(!SharedAppGroup.mainAppRecentlyActive(epoch: 0, now: 1_700_000_010))
    }

    @Test("Real activity still silences the NSE for at least 30 s and at most 60 s")
    func suppressionSpan() {
        for offset in stride(from: 0.0, to: 90.0, by: 0.9) {
            let activity = 1_700_000_000 + offset
            let stored = SharedAppGroup.activeEpochBucket(now: activity)
            #expect(SharedAppGroup.mainAppRecentlyActive(epoch: stored, now: activity + 29.9))
            #expect(!SharedAppGroup.mainAppRecentlyActive(epoch: stored, now: activity + 60))
        }
    }

    @Test("The extension mirrors the window and the check, and the app writes the bucket")
    func mirrorsAgree() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        let nse = try String(contentsOf: root.appendingPathComponent("pizziniNotificationService/NotificationService.swift"), encoding: .utf8)
        #expect(nse.contains("static let mainAppActiveWindow: TimeInterval = 60"))
        #expect(nse.contains("epoch > 0 && now - epoch < mainAppActiveWindow"))
        #expect(nse.contains("SharedAppGroup.mainAppRecentlyActive(epoch: epoch, now: now)"))
        let store = try String(contentsOf: root.appendingPathComponent("pizzini/ChatStore.swift"), encoding: .utf8)
        #expect(store.contains("SharedAppGroup.activeEpochBucket(now: Date().timeIntervalSince1970)"))
        #expect(!store.contains("Date().timeIntervalSince1970,\n                forKey: SharedAppGroup.mainAppActiveEpochKey"))
    }
}
