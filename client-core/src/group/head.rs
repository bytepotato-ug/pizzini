//! The chain head every group text and group action carries (PROTOCOL.md 13.6): the sender's `(epoch, last_op_digest)` at
//! the moment of sending, inside the sender key ciphertext. A member who receives it compares it with their own chain, so
//! an admin who hands different members different, individually valid operations for the same epoch can no longer keep
//! the groups apart unnoticed once those members write to each other. This detects the split; it cannot prevent it, no
//! protocol without a total order can.
//!
//! Memory only: nothing here is stored, and the records are not part of the equality of a [`ChatGroup`] (like the undo
//! log). The module is pure: no I/O, no clock.

use std::collections::BTreeMap;

use super::{ChatGroup, Digest, PeerId, MAX_MEMBERS};

/// First byte of the head. Valid UTF-8 never starts with it, and an action starts with the (small) action tag version.
pub const HEAD_MARKER: u8 = 0xFF;
/// Version of the head layout.
pub const HEAD_VERSION: u8 = 0x01;
/// Marker, version, epoch (u64 big endian), last op digest.
pub const HEAD_LEN: usize = 2 + 8 + 32;

/// Messages that disagree with our chain, in a row and with our own state unchanged, before one warning is shown. One
/// message is normal: after a contested epoch is decided a member briefly sits on the other branch.
pub const WARN_AFTER: u32 = 2;

/// The head of a group message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Head {
    pub epoch: u64,
    pub last_op_digest: Digest,
}

/// Why a plaintext has no usable head. Such a message is dropped: the head is mandatory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadError {
    /// Shorter than [`HEAD_LEN`].
    TooShort,
    /// Does not start with [`HEAD_MARKER`].
    NoMarker,
    /// A version this build does not know.
    UnknownVersion(u8),
}

/// `marker || version || epoch || last_op_digest || plaintext`.
pub fn wrap_head(epoch: u64, last_op_digest: &Digest, plaintext: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEAD_LEN + plaintext.len());
    out.push(HEAD_MARKER);
    out.push(HEAD_VERSION);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(last_op_digest);
    out.extend_from_slice(plaintext);
    out
}

/// The head and the rest. An empty rest is accepted here, the next decoder decides what it means.
pub fn split_head(plaintext: &[u8]) -> Result<(Head, &[u8]), HeadError> {
    if plaintext.len() < HEAD_LEN {
        return Err(HeadError::TooShort);
    }
    if plaintext[0] != HEAD_MARKER {
        return Err(HeadError::NoMarker);
    }
    if plaintext[1] != HEAD_VERSION {
        return Err(HeadError::UnknownVersion(plaintext[1]));
    }
    let mut e = [0u8; 8];
    e.copy_from_slice(&plaintext[2..10]);
    let mut d = [0u8; 32];
    d.copy_from_slice(&plaintext[10..HEAD_LEN]);
    Ok((Head { epoch: u64::from_be_bytes(e), last_op_digest: d }, &plaintext[HEAD_LEN..]))
}

/// How a received head relates to our chain of the group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadVerdict {
    /// The sender knows operations we do not have yet: we wait for them.
    Ahead,
    /// The epoch is outside the digest window (or before a snapshot): nothing to compare with.
    Unverifiable,
    Consistent,
    /// The sender sits on a branch that lost a contested epoch here.
    Stale,
    /// A different chain at an epoch we know.
    Diverged,
}

/// Compare `(epoch, digest)` of a sender with the chain of `g`.
pub fn head_verdict(g: &ChatGroup, epoch: u64, digest: &Digest) -> HeadVerdict {
    if epoch > g.current_epoch {
        return HeadVerdict::Ahead;
    }
    let expect = if epoch == g.current_epoch { Some(g.last_op_digest) } else { g.digest_for_epoch(epoch) };
    let Some(expect) = expect else { return HeadVerdict::Unverifiable };
    if &expect == digest {
        return HeadVerdict::Consistent;
    }
    if g.undo.lost.contains(digest) {
        return HeadVerdict::Stale;
    }
    HeadVerdict::Diverged
}

/// What one sender's recent disagreeing messages looked like.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadRecord {
    /// The head the sender keeps sending.
    pub key: (u64, Digest),
    /// Our own chain when it was first seen: a change of it starts the count again.
    pub ours: (u64, Digest),
    pub count: u32,
    pub warned: bool,
}

/// At most one record per member, so at most [`MAX_MEMBERS`]. Compares equal to every other set: memory only.
#[derive(Debug, Clone, Default)]
pub struct HeadRecords(BTreeMap<PeerId, HeadRecord>);

impl PartialEq for HeadRecords {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl HeadRecords {
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn get(&self, sender: &PeerId) -> Option<&HeadRecord> {
        self.0.get(sender)
    }

    /// Feed one message of `sender`. True exactly when the warning is due now: the second disagreeing message in a row
    /// with our own state unchanged, once per record. The warning changes no state.
    pub fn observe(&mut self, sender: &PeerId, verdict: HeadVerdict, head: &Head, ours: (u64, Digest)) -> bool {
        if verdict != HeadVerdict::Diverged {
            self.0.remove(sender);
            return false;
        }
        let key = (head.epoch, head.last_op_digest);
        if !self.0.contains_key(sender) && self.0.len() >= MAX_MEMBERS {
            return false;
        }
        match self.0.get_mut(sender) {
            Some(r) if r.key == key && r.ours == ours => r.count = r.count.saturating_add(1),
            _ => {
                self.0.insert(*sender, HeadRecord { key, ours, count: 1, warned: false });
            }
        }
        let r = self.0.get_mut(sender).expect("just inserted or updated");
        if r.count >= WARN_AFTER && !r.warned {
            r.warned = true;
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(b: u8) -> Digest {
        [b; 32]
    }

    #[test]
    fn codec_matches_the_fixed_vector() {
        let wrapped = wrap_head(3, &d(0xab), &[0x68, 0x69]);
        let mut expect = vec![0xff, 0x01, 0, 0, 0, 0, 0, 0, 0, 3];
        expect.extend_from_slice(&[0xab; 32]);
        expect.extend_from_slice(&[0x68, 0x69]);
        assert_eq!(wrapped, expect);
        assert_eq!(wrapped.len(), 44);
        let (head, rest) = split_head(&wrapped).unwrap();
        assert_eq!(head, Head { epoch: 3, last_op_digest: d(0xab) });
        assert_eq!(rest, &[0x68, 0x69]);
    }

    #[test]
    fn split_refuses_what_has_no_valid_head() {
        assert_eq!(split_head(&[0x68, 0x69]), Err(HeadError::TooShort));
        let mut short = vec![0xff, 0x01];
        short.extend_from_slice(&[0; 10]);
        assert_eq!(split_head(&short), Err(HeadError::TooShort));
        let mut v2 = vec![0xff, 0x02];
        v2.extend_from_slice(&[0; 40]);
        assert_eq!(split_head(&v2), Err(HeadError::UnknownVersion(2)));
        let mut plain = vec![0x01, 0x01];
        plain.extend_from_slice(&[0; 40]);
        assert_eq!(split_head(&plain), Err(HeadError::NoMarker));
        let mut empty_rest = vec![0xff, 0x01];
        empty_rest.extend_from_slice(&[0; 40]);
        assert_eq!(split_head(&empty_rest).unwrap().1, &[] as &[u8]);
    }

    fn group() -> ChatGroup {
        let mut g = ChatGroup::fresh([1; 16], "g".into(), Vec::new(), 0.0, 3, d(0x13));
        g.recent_op_digests = [(0, d(0x10)), (1, d(0x11)), (2, d(0x12)), (3, d(0x13))].into_iter().collect();
        g.undo.note_lost(d(0x99));
        g
    }

    #[test]
    fn verdict_table() {
        let g = group();
        let cases = [
            (3, 0x13, HeadVerdict::Consistent),
            (3, 0x77, HeadVerdict::Diverged),
            (2, 0x12, HeadVerdict::Consistent),
            (2, 0x77, HeadVerdict::Diverged),
            (1, 0x11, HeadVerdict::Consistent),
            (4, 0x77, HeadVerdict::Ahead),
            (3, 0x99, HeadVerdict::Stale),
            (2, 0x99, HeadVerdict::Stale),
        ];
        for (e, b, want) in cases {
            assert_eq!(head_verdict(&g, e, &d(b)), want, "({e}, {b:#x})");
        }
        let mut snap = group();
        snap.recent_op_digests = [(3, d(0x13))].into_iter().collect();
        assert_eq!(head_verdict(&snap, 2, &d(0x42)), HeadVerdict::Unverifiable);
    }

    #[test]
    fn warning_after_two_in_a_row_once_and_reset_by_a_change() {
        let s: PeerId = [7; 33];
        let mut r = HeadRecords::default();
        let bad = Head { epoch: 3, last_op_digest: d(0x77) };
        let ours = (3, d(0x13));
        assert!(!r.observe(&s, HeadVerdict::Diverged, &bad, ours));
        assert!(r.observe(&s, HeadVerdict::Diverged, &bad, ours));
        assert!(!r.observe(&s, HeadVerdict::Diverged, &bad, ours));
        // Our own state moved on: the count starts again.
        assert!(!r.observe(&s, HeadVerdict::Diverged, &bad, (4, d(0x14))));
        assert_eq!(r.get(&s).unwrap().count, 1);
        // The sender caught up: the record is gone.
        assert!(!r.observe(&s, HeadVerdict::Consistent, &Head { epoch: 4, last_op_digest: d(0x14) }, (4, d(0x14))));
        assert!(r.is_empty());
        // Other verdicts never warn and never leave a record.
        for v in [HeadVerdict::Ahead, HeadVerdict::Stale, HeadVerdict::Unverifiable] {
            assert!(!r.observe(&s, v, &bad, ours));
            assert!(!r.observe(&s, v, &bad, ours));
            assert!(r.is_empty());
        }
    }

    #[test]
    fn records_stay_within_the_member_limit() {
        let mut r = HeadRecords::default();
        let bad = Head { epoch: 3, last_op_digest: d(0x77) };
        for i in 0..(MAX_MEMBERS as u8 + 20) {
            r.observe(&[i; 33], HeadVerdict::Diverged, &bad, (3, d(0x13)));
        }
        assert_eq!(r.len(), MAX_MEMBERS);
    }
}
