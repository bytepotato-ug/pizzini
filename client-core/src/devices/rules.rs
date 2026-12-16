//! The time driven rules of linked devices (`ChatStore+DeviceKeys.swift` pure rules, `DeviceMessages.swift`
//! `DeviceReceiveRules` and `RelayWireDecision`). Pure functions of an injected clock (unix seconds as `f64`), so the
//! half-linked timers and the relay protocol marker are state machines a test can drive without sleeping.

// ───── half linked devices ───────────────────────────────────────────────────────────────────────────────

/// What happens to a device that was linked but has not heard from device 1 (`LinkPendingRules`).
pub mod link_pending {
    /// A newly provisioned device that has not received a single envelope from device 1 (proven by device 1's listed
    /// key) within this long erases itself.
    pub const DEADLINE: f64 = 15.0 * 60.0;
    /// The main device keeps retrying after a link for this long, then removes a device that never answered (it has
    /// erased itself by then).
    pub const PRIMARY_PATIENCE: f64 = 20.0 * 60.0;
    /// How often the main device repeats the list and the channel set-up.
    pub const PRIMARY_RETRY_INTERVAL: f64 = 60.0;

    pub fn should_wipe(pending_since: Option<f64>, now: f64) -> bool {
        pending_since.is_some_and(|s| now - s >= DEADLINE)
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum PrimaryAction {
        Wait,
        Retry,
        RemoveUnanswered,
    }

    impl PrimaryAction {
        pub fn name(self) -> &'static str {
            match self {
                PrimaryAction::Wait => "wait",
                PrimaryAction::Retry => "retry",
                PrimaryAction::RemoveUnanswered => "removeUnanswered",
            }
        }
    }

    pub fn primary_action(published_at: f64, last_heard: Option<f64>, last_retry: Option<f64>, now: f64) -> PrimaryAction {
        if last_heard.is_some_and(|h| h >= published_at) {
            return PrimaryAction::Wait;
        }
        if now - published_at >= PRIMARY_PATIENCE {
            return PrimaryAction::RemoveUnanswered;
        }
        if last_retry.is_some_and(|l| now - l < PRIMARY_RETRY_INTERVAL) {
            return PrimaryAction::Wait;
        }
        PrimaryAction::Retry
    }
}

// ───── restored primary ──────────────────────────────────────────────────────────────────────────────────

/// A primary restored from a backup holds an OLD copy of its own device list: devices linked after the backup are
/// missing from it, and a list published from it would make them erase themselves. So it does not publish at once when
/// its backup knew linked devices: it waits for a newer own list from those devices, up to [`GRACE`] (`RestorePublishRules`).
pub mod restore_publish {
    pub const GRACE: f64 = 5.0 * 60.0;

    /// Whether the restored primary publishes its list now. `waiting_since`: when the restore happened (None: not a
    /// restore, publish at once). `backup_knew_linked_devices`: the restored store has ever assigned a device id above 1.
    pub fn publish_now(waiting_since: Option<f64>, backup_knew_linked_devices: bool, now: f64) -> bool {
        match waiting_since {
            Some(since) if backup_knew_linked_devices => now - since >= GRACE,
            _ => true,
        }
    }

    /// The devices of the backup's own list that the fallback publication keeps. A backup older than a removal still names the
    /// removed device, and a list published from it would bring that device back with a counter above everything the contacts
    /// hold. So the list names device 1 and only the devices that proved themselves alive during the wait (an envelope under
    /// their listed key); a device the backup named that never answered is dropped, and its id is never handed out again.
    pub fn entries_to_keep(backup_ids: &[u8], proven: &std::collections::BTreeSet<u8>) -> std::collections::BTreeSet<u8> {
        std::iter::once(1).chain(backup_ids.iter().copied().filter(|d| *d != 1 && proven.contains(d))).collect()
    }
}

// ───── channels ──────────────────────────────────────────────────────────────────────────────────────────

/// How long we keep asking a device of a contact to open a channel (`DeviceChannelPolicy`, phantom devices L9).
pub mod channel_policy {
    pub const GIVE_UP_AFTER: f64 = 7.0 * 86_400.0;
    /// At most one bundle request per device and this long.
    pub const BUNDLE_REQUEST_INTERVAL: f64 = 600.0;

    pub fn should_give_up(wanted_since: f64, now: f64) -> bool {
        now - wanted_since >= GIVE_UP_AFTER
    }
}

// ───── held envelopes (L11) ──────────────────────────────────────────────────────────────────────────────

/// An envelope the device gate refused because the list that makes it acceptable has not arrived yet.
#[derive(Clone, Debug, PartialEq)]
pub struct GatedFrame {
    pub sealed: Vec<u8>,
    pub is_ack_frame: bool,
    pub chain_seed: bool,
    pub held_since: f64,
    /// Identity the envelope claims to come from (cheap to read, not trusted): the unit of the per sender cap.
    pub sender: Option<Vec<u8>>,
}

/// In memory only, tried again whenever a device list is adopted (`GatedFrameBuffer`).
#[derive(Clone, Debug, Default)]
pub struct GatedFrameBuffer {
    frames: Vec<GatedFrame>,
}

impl GatedFrameBuffer {
    pub const CAPACITY: usize = 20;
    /// One sender can take at most this many places, so a device that floods cannot push everybody else's frames out.
    pub const PER_SENDER_CAPACITY: usize = 4;
    pub const LIFETIME: f64 = 60.0 * 60.0;

    pub fn frames(&self) -> &[GatedFrame] {
        &self.frames
    }

    /// Hold a frame (one copy of each; when full the oldest of the sender with the most frames goes).
    pub fn hold(&mut self, frame: GatedFrame, now: f64) {
        self.frames.retain(|f| now - f.held_since < Self::LIFETIME);
        if self.frames.iter().any(|f| f.sealed == frame.sealed) {
            return;
        }
        if let Some(sender) = &frame.sender {
            let mine: Vec<usize> = (0..self.frames.len()).filter(|i| self.frames[*i].sender.as_ref() == Some(sender)).collect();
            if mine.len() >= Self::PER_SENDER_CAPACITY {
                self.frames.remove(mine[0]);
            }
        }
        if self.frames.len() >= Self::CAPACITY {
            let mut counts: std::collections::HashMap<&Vec<u8>, usize> = std::collections::HashMap::new();
            for f in &self.frames {
                if let Some(s) = &f.sender {
                    *counts.entry(s).or_default() += 1;
                }
            }
            // Ties: the first sender seen with the highest count, as `max(by:)` keeps the last of equals in Swift
            // but every caller here is single threaded, so the order of equals is not observable in the rules.
            let heaviest = counts.iter().max_by(|a, b| a.1.cmp(b.1).then_with(|| b.0.cmp(a.0))).map(|(s, _)| (*s).clone());
            match heaviest.and_then(|h| self.frames.iter().position(|f| f.sender.as_ref() == Some(&h))) {
                Some(i) => {
                    self.frames.remove(i);
                }
                None => {
                    self.frames.remove(0);
                }
            }
        }
        self.frames.push(frame);
    }

    /// Everything still worth trying; the buffer is emptied.
    pub fn take_all(&mut self, now: f64) -> Vec<GatedFrame> {
        let fresh: Vec<GatedFrame> = self.frames.iter().filter(|f| now - f.held_since < Self::LIFETIME).cloned().collect();
        self.frames.clear();
        fresh
    }
}

// ───── transcripts ───────────────────────────────────────────────────────────────────────────────────────

/// Lifetime of a message copy and of a read mark for our own devices (backlog rules: 3 days for messages and
/// actions, 7 days for account changes, 1 day for read state, 1 hour for a list nudge during linking).
pub mod backlog_ttl {
    pub const TRANSCRIPT: u32 = 3 * 86_400;
    pub const ACCOUNT_SYNC: u32 = 7 * 86_400;
    pub const READ_SYNC: u32 = 86_400;
    pub const LIST_NUDGE: u32 = 3_600;
    pub const LIST_PUBLISH: u32 = 7 * 86_400;
    /// A file chunk copy kept for a device without a ready channel. The value also marks such items in the backlog, so
    /// the budget below counts them apart from everything else (a chunk cannot push a list or an account sync out).
    pub const CHUNK: u32 = 6 * 3600;
    /// Chunk copies kept per device and their size, together: a 2 MiB file fits, a 64 MiB one does not.
    pub const CHUNK_ITEMS_PER_DEVICE: usize = 32;
    pub const CHUNK_BYTES_PER_DEVICE: usize = 32 * 64 * 1024 + 4096;
}

// ───── relay protocol marker (PROTOCOL 7.13.10) ──────────────────────────────────────────────────────────

/// Which relay protocol version this client speaks to one relay, and how it finds out (`RelayWireDecision`).
pub mod relay_wire {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Mode {
        V3,
        V4,
    }

    /// A relay found to answer only version 3 is asked again for version 4 after this long.
    pub const REPROBE_INTERVAL: f64 = 15.0 * 60.0;
    /// A relay is held to be version 3 only after two failed version 4 attempts (each followed by a version 3
    /// connection that got its STATUS answer) at least this far apart: one dropped connection proves nothing.
    pub const EVIDENCE_SPACING: f64 = 60.0;
    /// The first piece of evidence is forgotten after this long.
    pub const EVIDENCE_LIFETIME: f64 = 30.0 * 60.0;

    #[derive(Clone, Copy, Debug, Default, PartialEq)]
    pub struct Knowledge {
        /// The relay answered a STATUS request on a version 4 connection with protocol version 4.
        pub confirmed_v4: bool,
        /// Sticky: the relay ever did. A relay that has seen a version 4 HELLO of this account refuses HELLO version 3
        /// for it (7.13.1), so falling back after a dropped connection would lock this device out.
        pub ever_confirmed_v4: bool,
        /// A version 4 HELLO ended the connection before the relay sent anything: the next attempt uses version 3.
        pub provisional_v3: bool,
        /// When the relay was last found to be version 3 only.
        pub v3_only_since: Option<f64>,
        /// When a version 4 attempt failed and version 3 then answered: the first of two independent pieces of evidence.
        pub first_evidence_at: Option<f64>,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Observation {
        /// STATUS_RESPONSE with protocol version 4 on a version 4 connection.
        V4StatusAnswered,
        /// A version 4 connection ended before the relay sent a single frame.
        V4ClosedBeforeAnyFrame,
        /// STATUS_RESPONSE with protocol version 3 on a version 3 connection.
        V3StatusAnswered,
    }

    /// The HELLO version for the next connection. `needs_v4`: this device is not device 1, or the account or any
    /// contact has a second device; otherwise version 3 does everything.
    pub fn next_mode(needs_v4: bool, k: &Knowledge, now: f64) -> Mode {
        if !needs_v4 {
            return Mode::V3;
        }
        if k.ever_confirmed_v4 {
            return Mode::V4;
        }
        if k.provisional_v3 {
            return Mode::V3;
        }
        if k.v3_only_since.is_some_and(|s| now - s < REPROBE_INTERVAL) {
            return Mode::V3;
        }
        Mode::V4
    }

    pub fn update(k: &Knowledge, after: Observation, now: f64) -> Knowledge {
        let mut k = *k;
        match after {
            Observation::V4StatusAnswered => {
                k.confirmed_v4 = true;
                k.ever_confirmed_v4 = true;
                k.provisional_v3 = false;
                k.v3_only_since = None;
                k.first_evidence_at = None;
            }
            Observation::V4ClosedBeforeAnyFrame => {
                k.confirmed_v4 = false;
                k.provisional_v3 = true;
            }
            Observation::V3StatusAnswered => {
                if k.provisional_v3 {
                    k.provisional_v3 = false;
                    match k.first_evidence_at {
                        Some(first) if now - first <= EVIDENCE_LIFETIME => {
                            // Evidence closer than the spacing to the first counts as the same event.
                            if now - first >= EVIDENCE_SPACING {
                                k.v3_only_since = Some(now);
                            }
                        }
                        _ => k.first_evidence_at = Some(now),
                    }
                }
            }
        }
        k
    }
}

// ───── receive rules ─────────────────────────────────────────────────────────────────────────────────────

/// Plausibility of a transcript timestamp: not more than a day ahead of `now`, not older than the 7 day relay queue
/// limit plus one day (`DeviceReceiveRules.isPlausible`).
pub fn transcript_plausible(sent_at_millis: u64, now_secs: f64) -> bool {
    crate::envelope::transcript_plausible(sent_at_millis, (now_secs * 1000.0) as i64)
}

/// `DeviceReceiveRules.isOwnSibling`.
pub use crate::envelope::is_own_sibling;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_pending_timers() {
        assert!(!link_pending::should_wipe(None, 1e9));
        assert!(!link_pending::should_wipe(Some(0.0), 899.0));
        assert!(link_pending::should_wipe(Some(0.0), 900.0));
        use link_pending::PrimaryAction::*;
        assert_eq!(link_pending::primary_action(0.0, Some(0.0), None, 5000.0), Wait);
        assert_eq!(link_pending::primary_action(0.0, None, None, 10.0), Retry);
        assert_eq!(link_pending::primary_action(0.0, None, Some(5.0), 30.0), Wait);
        assert_eq!(link_pending::primary_action(0.0, None, Some(5.0), 70.0), Retry);
        assert_eq!(link_pending::primary_action(0.0, None, None, 1200.0), RemoveUnanswered);
        assert_eq!(link_pending::primary_action(100.0, Some(50.0), None, 130.0), Retry, "a sign of life before the publish does not count");
    }

    #[test]
    fn restore_wait() {
        assert!(restore_publish::publish_now(None, true, 0.0));
        assert!(restore_publish::publish_now(Some(0.0), false, 1.0));
        assert!(!restore_publish::publish_now(Some(0.0), true, 299.0));
        assert!(restore_publish::publish_now(Some(0.0), true, 300.0));
    }

    #[test]
    fn a_restored_primary_keeps_only_the_proven_devices() {
        let keep = |proven: &[u8]| restore_publish::entries_to_keep(&[1, 2, 3], &proven.iter().copied().collect()).into_iter().collect::<Vec<u8>>();
        assert_eq!(keep(&[]), vec![1]);
        assert_eq!(keep(&[3]), vec![1, 3]);
        assert_eq!(keep(&[2, 3]), vec![1, 2, 3]);
        // A device the backup did not name is not taken in, whatever the proof says.
        assert_eq!(keep(&[4]), vec![1]);
        // Device 1 stays even when the backup list does not name it.
        assert_eq!(restore_publish::entries_to_keep(&[], &Default::default()).into_iter().collect::<Vec<u8>>(), vec![1]);
    }

    #[test]
    fn gated_buffer_caps() {
        let mut b = GatedFrameBuffer::default();
        for i in 0..10u8 {
            b.hold(GatedFrame { sealed: vec![i], is_ack_frame: false, chain_seed: false, held_since: 0.0, sender: Some(vec![1]) }, 1.0);
        }
        assert_eq!(b.frames().len(), GatedFrameBuffer::PER_SENDER_CAPACITY);
        for i in 0..30u8 {
            b.hold(GatedFrame { sealed: vec![100 + i], is_ack_frame: false, chain_seed: false, held_since: 0.0, sender: Some(vec![2 + i % 6]) }, 1.0);
        }
        assert!(b.frames().len() <= GatedFrameBuffer::CAPACITY);
        assert!(b.take_all(GatedFrameBuffer::LIFETIME + 5.0).is_empty());
    }

    #[test]
    fn relay_wire_needs_two_pieces_of_evidence() {
        use relay_wire::*;
        let mut k = Knowledge::default();
        assert_eq!(next_mode(true, &k, 0.0), Mode::V4);
        assert_eq!(next_mode(false, &k, 0.0), Mode::V3);
        k = update(&k, Observation::V4ClosedBeforeAnyFrame, 0.0);
        assert_eq!(next_mode(true, &k, 1.0), Mode::V3);
        k = update(&k, Observation::V3StatusAnswered, 2.0);
        assert!(k.v3_only_since.is_none() && k.first_evidence_at == Some(2.0));
        assert_eq!(next_mode(true, &k, 3.0), Mode::V4);
        k = update(&k, Observation::V4ClosedBeforeAnyFrame, 10.0);
        k = update(&k, Observation::V3StatusAnswered, 20.0);
        assert!(k.v3_only_since.is_none(), "closer than a minute is the same event");
        k = update(&k, Observation::V4ClosedBeforeAnyFrame, 70.0);
        k = update(&k, Observation::V3StatusAnswered, 80.0);
        assert_eq!(k.v3_only_since, Some(80.0));
        assert_eq!(next_mode(true, &k, 100.0), Mode::V3);
        assert_eq!(next_mode(true, &k, 80.0 + REPROBE_INTERVAL + 1.0), Mode::V4);
        k = update(&k, Observation::V4StatusAnswered, 2000.0);
        assert_eq!(next_mode(true, &k, 2001.0), Mode::V4);
        k = update(&k, Observation::V4ClosedBeforeAnyFrame, 2002.0);
        assert_eq!(next_mode(true, &k, 2003.0), Mode::V4, "a relay that confirmed version 4 once stays on it (M6)");
    }
}
