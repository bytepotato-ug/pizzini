import Foundation

nonisolated extension AccountSyncRules {
    /// The "last seen" mark after the other device emptied a chat at `cutoff`: it moves forward to the cutoff
    /// but never past `now`, with or without a mark held. A stamp a little ahead of this clock (still accepted
    /// by `clampedStamp`) must not make messages that arrive in that window count as read.
    /// Same rule as `last_seen_after_clear` in the Rust client core.
    static func lastSeenAfterClear(held: Date?, cutoff: Date, now: Date) -> Date {
        max(held ?? .distantPast, min(cutoff, now))
    }

    /// The system line a contact added by another device of ours starts with. Trust is per device: the
    /// contact is on the lowest trust rung here until it is verified on this device.
    static func siblingAddedRowText() -> String {
        String(localized: "Added from your other device. Not verified on this device yet.", comment: "System line shown at the top of a new one-to-one chat whose contact was added on another device of the same account. It says the contact has not been verified on this device")
    }
}
