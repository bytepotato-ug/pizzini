//! Session replacement guard, host side (PROTOCOL 11.8, "Session replacement"). The rule itself lives in the crypto core
//! (`pizzini_crypto_core::session_replacement_decision`, shared with the iOS app through the C ABI): a PreKey message that
//! would replace a session the peer has acknowledged is refused unless we served the bundle it uses, the user accepted
//! it, or there is no acknowledged session. This module is what a host does with a refused frame: keep it, tell the user
//! once in a while, and replay it after the user accepted. Port of `HeldSessionReplacements` and
//! `SessionReplacementPolicy` in `pizzini/pizzini/SessionReplacement.swift`.

/// At most one "new secure session" notice per contact device in this interval, so a peer cannot flood the chat.
pub const NOTICE_INTERVAL: f64 = 10.0 * 60.0;
/// Held frames are kept this long (the user may need a while to compare the safety number).
pub const HOLD_LIFETIME: f64 = 24.0 * 60.0 * 60.0;
/// Frames kept per contact device; a peer retransmits, the newest ones matter.
pub const PER_DEVICE_CAPACITY: usize = 8;
/// Frames kept in total.
pub const CAPACITY: usize = 32;
/// Persisted in the core's snapshot: frames up to this size, and this much in all.
pub const MAX_PERSISTED_FRAME: usize = 32 * 1024;
pub const MAX_PERSISTED_BLOB: usize = 500 * 1024;

/// A refused bundle keeps the pair-again banner up this long (`PairKeyPolicy.refusalLifetime`).
pub const REFUSAL_LIFETIME: f64 = HOLD_LIFETIME;

/// `PairKeyPolicy.needsPairAgain` (PROTOCOL 11.10): `status` is `DeviceStore::pair_status` (2: the contact proved it holds
/// the pair key). The user is sent to the QR scan, and not offered "accept", when a new session of that contact is held or a
/// bundle of it was refused lately (`last_refusal`).
pub fn needs_pair_again(status: u8, has_held_session: bool, last_refusal: Option<f64>, now: f64) -> bool {
    if status != 2 {
        return false;
    }
    if has_held_session {
        return true;
    }
    last_refusal.is_some_and(|t| now - t < REFUSAL_LIFETIME)
}

/// `SessionReplacementPolicy.mayShowNotice`: `last_notice` is when the previous notice for this contact device was shown.
pub fn may_show_notice(last_notice: Option<f64>, now: f64) -> bool {
    match last_notice {
        None => true,
        Some(t) => now - t >= NOTICE_INTERVAL,
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct HeldFrame {
    pub sealed: Vec<u8>,
    /// Arrived on the no token chain seed pipe (`handle_chain_seed_frame`) rather than as a SEND.
    pub chain_seed: bool,
    pub held_since: f64,
}

/// In memory only. A peer whose session is not acknowledged keeps resending, so a frame lost with the process comes
/// again; the notice is rate limited so the repeat does not nag.
#[derive(Clone, Debug, Default)]
pub struct HeldReplacements {
    /// `(identity, device, frame)`, oldest first.
    frames: Vec<(Vec<u8>, u8, HeldFrame)>,
    notices: Vec<(Vec<u8>, u8, f64)>,
}

impl HeldReplacements {
    fn prune(&mut self, now: f64) {
        self.frames.retain(|(_, _, f)| now - f.held_since < HOLD_LIFETIME);
        self.notices.retain(|(_, _, t)| now - t < HOLD_LIFETIME);
    }

    /// Keep a refused frame (one copy of each). Returns true when the user should be told now.
    pub fn hold(&mut self, identity: &[u8], device: u8, frame: HeldFrame, now: f64) -> bool {
        self.prune(now);
        if !self.frames.iter().any(|(i, d, f)| i == identity && *d == device && f.sealed == frame.sealed) {
            let mine: Vec<usize> = (0..self.frames.len()).filter(|k| self.frames[*k].0 == identity && self.frames[*k].1 == device).collect();
            if mine.len() >= PER_DEVICE_CAPACITY {
                self.frames.remove(mine[0]);
            }
            if self.frames.len() >= CAPACITY {
                self.frames.remove(0);
            }
            self.frames.push((identity.to_vec(), device, frame));
        }
        let last = self.notices.iter().find(|(i, d, _)| i == identity && *d == device).map(|(_, _, t)| *t);
        if !may_show_notice(last, now) {
            return false;
        }
        self.notices.retain(|(i, d, _)| !(i == identity && *d == device));
        self.notices.push((identity.to_vec(), device, now));
        true
    }

    /// Contact devices with at least one held frame.
    pub fn devices(&mut self, now: f64) -> Vec<(Vec<u8>, u8)> {
        self.prune(now);
        let mut out: Vec<(Vec<u8>, u8)> = Vec::new();
        for (i, d, _) in &self.frames {
            if !out.iter().any(|(oi, od)| oi == i && od == d) {
                out.push((i.clone(), *d));
            }
        }
        out
    }

    /// The held frames as the core keeps them in its snapshot (`DeviceStore::set_held_replacements`):
    /// `u8 1 || u32 n || n x (u16 id_len || id || u8 device || u8 flags(bit 0 chain seed) || u64 held_since_ms ||
    /// u32 len || sealed)`. A frame over `MAX_PERSISTED_FRAME` is not kept (it stays in memory), and the blob stops at
    /// `MAX_PERSISTED_BLOB`. The rate limit of the notices is not persisted.
    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        let mut n = 0u32;
        for (id, device, f) in &self.frames {
            if f.sealed.len() > MAX_PERSISTED_FRAME || body.len() + f.sealed.len() + id.len() + 32 > MAX_PERSISTED_BLOB {
                continue;
            }
            body.extend_from_slice(&(id.len() as u16).to_be_bytes());
            body.extend_from_slice(id);
            body.push(*device);
            body.push(u8::from(f.chain_seed));
            body.extend_from_slice(&((f.held_since * 1000.0).round().max(0.0) as u64).to_be_bytes());
            body.extend_from_slice(&(f.sealed.len() as u32).to_be_bytes());
            body.extend_from_slice(&f.sealed);
            n += 1;
        }
        if n == 0 {
            return Vec::new();
        }
        let mut out = vec![1u8];
        out.extend_from_slice(&n.to_be_bytes());
        out.extend_from_slice(&body);
        out
    }

    /// Inverse of `encode`; anything malformed gives an empty buffer.
    pub fn decode(bytes: &[u8]) -> Self {
        fn take<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
            let (h, t) = (b.get(..n)?, b.get(n..)?);
            *b = t;
            Some(h)
        }
        fn parse(b: &mut &[u8], out: &mut HeldReplacements) -> Option<()> {
            if take(b, 1)?[0] != 1 {
                return None;
            }
            let n = u32::from_be_bytes(take(b, 4)?.try_into().ok()?);
            for _ in 0..n.min(CAPACITY as u32) {
                let id_len = u16::from_be_bytes(take(b, 2)?.try_into().ok()?) as usize;
                let id = take(b, id_len)?.to_vec();
                let device = take(b, 1)?[0];
                let flags = take(b, 1)?[0];
                let at = u64::from_be_bytes(take(b, 8)?.try_into().ok()?) as f64 / 1000.0;
                let len = u32::from_be_bytes(take(b, 4)?.try_into().ok()?) as usize;
                let sealed = take(b, len)?.to_vec();
                out.frames.push((id, device, HeldFrame { sealed, chain_seed: flags & 1 == 1, held_since: at }));
            }
            Some(())
        }
        let mut out = Self::default();
        let mut b = bytes;
        if !bytes.is_empty() && parse(&mut b, &mut out).is_none() {
            return Self::default();
        }
        out
    }

    /// Whether any device of `identity` has a held frame.
    pub fn has_held(&self, identity: &[u8]) -> bool {
        self.frames.iter().any(|(i, _, _)| i == identity)
    }

    /// Take the frames of one device, oldest first (accepted: replay them; ignored: drop them).
    pub fn take(&mut self, identity: &[u8], device: u8, now: f64) -> Vec<HeldFrame> {
        self.prune(now);
        let mut out = Vec::new();
        self.frames.retain(|(i, d, f)| {
            if i == identity && *d == device {
                out.push(f.clone());
                false
            } else {
                true
            }
        });
        self.notices.retain(|(i, d, _)| !(i == identity && *d == device));
        out
    }

    /// Forget everything about a contact (deleted or blocked).
    pub fn forget(&mut self, identity: &[u8]) {
        self.frames.retain(|(i, _, _)| i != identity);
        self.notices.retain(|(i, _, _)| i != identity);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(b: u8, at: f64) -> HeldFrame {
        HeldFrame { sealed: vec![b; 4], chain_seed: false, held_since: at }
    }

    #[test]
    fn notice_is_shown_once_per_interval() {
        let mut h = HeldReplacements::default();
        let p = [1u8; 33];
        assert!(h.hold(&p, 1, frame(1, 0.0), 0.0));
        assert!(!h.hold(&p, 1, frame(2, 5.0), 5.0));
        assert!(!h.hold(&p, 1, frame(3, 599.0), 599.0));
        assert!(h.hold(&p, 1, frame(4, 600.0), 600.0));
        // Another device of the same contact has its own notice.
        assert!(h.hold(&p, 2, frame(5, 601.0), 601.0));
    }

    #[test]
    fn frames_are_capped_deduplicated_and_taken_in_order() {
        let mut h = HeldReplacements::default();
        let p = [1u8; 33];
        for k in 0..12u8 {
            h.hold(&p, 1, frame(k, k as f64), k as f64);
        }
        h.hold(&p, 1, frame(11, 20.0), 20.0);
        let got = h.take(&p, 1, 30.0);
        assert_eq!(got.len(), PER_DEVICE_CAPACITY);
        assert_eq!(got[0].sealed, vec![4u8; 4]);
        assert_eq!(got.last().unwrap().sealed, vec![11u8; 4]);
        assert!(h.take(&p, 1, 31.0).is_empty());
    }

    #[test]
    fn the_persisted_form_round_trips() {
        let mut h = HeldReplacements::default();
        let p = [1u8; 33];
        h.hold(&p, 1, HeldFrame { sealed: vec![7; 40], chain_seed: true, held_since: 1000.5 }, 1000.5);
        h.hold(&p, 2, HeldFrame { sealed: vec![8; 40], chain_seed: false, held_since: 1001.0 }, 1001.0);
        let blob = h.encode();
        let mut back = HeldReplacements::decode(&blob);
        assert_eq!(back.devices(1002.0), vec![(p.to_vec(), 1), (p.to_vec(), 2)]);
        let f = back.take(&p, 1, 1002.0);
        assert_eq!(f, vec![HeldFrame { sealed: vec![7; 40], chain_seed: true, held_since: 1000.5 }]);
        assert!(HeldReplacements::decode(&blob[..blob.len() - 3]).devices(1002.0).is_empty());
        assert!(HeldReplacements::default().encode().is_empty());
    }

    #[test]
    fn frames_expire() {
        let mut h = HeldReplacements::default();
        let p = [1u8; 33];
        h.hold(&p, 1, frame(1, 0.0), 0.0);
        assert_eq!(h.devices(HOLD_LIFETIME - 1.0), vec![(p.to_vec(), 1)]);
        assert!(h.devices(HOLD_LIFETIME + 1.0).is_empty());
    }
}
