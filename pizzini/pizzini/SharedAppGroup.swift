import Foundation

/// Constants for the App Group container shared between the main app
/// and the Notification Service Extension. The main app writes the
/// authoritative `unreadCount`; the NSE reads + increments it on push
/// receive while the app is dead.
///
/// Mirror of `pizziniNotificationService/NotificationService.swift`.
/// Keep both in sync.
enum SharedAppGroup {
    #if os(macOS)
    /// macOS app groups are team-prefixed (`<TeamID>.group.…`): that form
    /// needs no portal registration and, since macOS 15, never raises the
    /// "would like to access data from other apps" prompt, which an
    /// unprovisioned `group.…` identifier does. Must equal the entitlement
    /// in `pizzini-macOS.entitlements` (`$(TeamIdentifierPrefix)group.…`).
    static let identifier = "N3WYDR67GB.group.com.bytepotato.pizzini"
    #else
    static let identifier = "group.com.bytepotato.pizzini"
    #endif
    static let unreadCountKey = "unreadCount"
    /// Per-resync floor for NSE bumps. Main app writes
    /// `state.totalUnread` here on every `refreshAppBadge`; the NSE
    /// caps its additions at `floor + nseBadgeCap`. Mirrors the
    /// constant in `NotificationService.swift`.
    static let nseBadgeFloorKey = "nseBadgeFloor"
    static let nseBadgeCap = 5
    /// Main app sets this when the user has muted notifications and
    /// the NSE should not touch the badge. Cleared on resume.
    static let suppressBadgeKey = "suppressBadgeBump"

    /// Wall-clock seconds-since-1970 written by the main app on every
    /// `refreshAppBadge`. The NSE reads it before bumping; if the main
    /// app touched the badge within `mainAppActiveWindow` seconds, the
    /// NSE skips its own bump entirely on the assumption that the main
    /// app already has the authoritative count.
    ///
    /// Why this exists. The race that motivated this: in-foreground
    /// chat, push arrives. Relay delivers the same message. Main app
    /// processes → `markRead` → `setBadgeCount(0)` → writes
    /// `unreadCountKey=0`. The NSE fires for the same push immediately
    /// after, reads `unreadCountKey=0`, bumps to 1, sets `badge=1`.
    /// Net result: badge=1 for a message the user has already read.
    /// Across 5 messages in a row, the badge ends up at 5.
    static let mainAppActiveEpochKey = "mainAppActiveEpoch"

    /// Seconds the main app's activity epoch suppresses NSE bumps.
    /// 30 s covers the race window between APNs delivery and the
    /// relay's delivery of the same payload (main app processes it
    /// either way), with margin for slower Tor circuits. After this
    /// window, the NSE assumes the main app is dead or background-
    /// suspended and resumes bumping.
    ///
    /// The epoch is stored rounded down to a multiple of
    /// `mainAppActiveBucket` (see `activeEpochBucket(now:)`), so the plist
    /// no longer names the exact second of the last foreground. Rounding
    /// down makes a stored value up to one bucket older than the real
    /// activity; the window is one bucket longer than the 30 s the
    /// suppression is meant to last, so it still covers at least 30 s and
    /// at most 60 s after the last activity.
    static let mainAppActiveWindow: TimeInterval = 60

    /// Granularity of the stored activity epoch, in seconds.
    static let mainAppActiveBucket: TimeInterval = 30

    /// The value the main app writes for `now`: the start of its bucket.
    nonisolated static func activeEpochBucket(now: TimeInterval) -> TimeInterval {
        (now / mainAppActiveBucket).rounded(.down) * mainAppActiveBucket
    }

    /// True when the NSE must leave the badge alone: the main app was
    /// active recently enough that it holds the authoritative count.
    /// Mirror of the check in `NotificationService.swift`.
    nonisolated static func mainAppRecentlyActive(epoch: TimeInterval, now: TimeInterval) -> Bool {
        epoch > 0 && now - epoch < mainAppActiveWindow
    }

    static var defaults: UserDefaults? {
        UserDefaults(suiteName: identifier)
    }
}
