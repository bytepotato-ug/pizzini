//! Byte codecs for the messenger state a host has to keep across a restart, until stage 3 puts storage into the core
//! (docs/ANDROID.md 3.5, open risk (e)): a conversation log (`Row`s), a group (`ChatGroup`) and the message action ledger.
//! The host treats each blob as opaque: it seals it, stores it and hands it back to `PizziniMessenger::import_*`.
//!
//! Format: one version byte, then fields in a fixed order, big endian. Counts and lengths are checked against the bytes
//! that are left before anything is allocated, so a damaged or hostile blob gives an error and never a large allocation
//! or a panic. The blobs hold exactly the fields of the core types; nothing is derived on import.

use std::collections::{BTreeMap, BTreeSet};

use pizzini_client_core::actions::{Attachment, Reaction, Row, RowKind, Side};
use pizzini_client_core::group::{ChatGroup, DeviceChainKey, GroupMember, GroupRole, MemberStatus};
use pizzini_client_core::ledger::{Ledger, Pending, PendingKind, Tombstone};

const ROWS_V1: u8 = 0x31;
const GROUP_V1: u8 = 0x47;
const LEDGER_V1: u8 = 0x4c;

#[derive(Debug)]
pub struct Corrupt(pub &'static str);

struct W(Vec<u8>);

impl W {
    fn new(tag: u8) -> Self {
        W(vec![tag])
    }
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn bool(&mut self, v: bool) {
        self.0.push(v as u8);
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn f64(&mut self, v: f64) {
        self.u64(v.to_bits());
    }
    fn bytes(&mut self, v: &[u8]) {
        self.u32(v.len() as u32);
        self.0.extend_from_slice(v);
    }
    fn str(&mut self, v: &str) {
        self.bytes(v.as_bytes());
    }
    fn raw(&mut self, v: &[u8]) {
        self.0.extend_from_slice(v);
    }
    fn opt_bytes(&mut self, v: &Option<Vec<u8>>) {
        self.bool(v.is_some());
        if let Some(b) = v {
            self.bytes(b);
        }
    }
    fn opt_f64(&mut self, v: Option<f64>) {
        self.bool(v.is_some());
        if let Some(x) = v {
            self.f64(x);
        }
    }
}

struct R<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> R<'a> {
    fn new(b: &'a [u8], tag: u8) -> Result<Self, Corrupt> {
        match b.first() {
            Some(t) if *t == tag => Ok(R { b, at: 1 }),
            _ => Err(Corrupt("unknown blob type or version")),
        }
    }
    fn left(&self) -> usize {
        self.b.len() - self.at
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], Corrupt> {
        if n > self.left() {
            return Err(Corrupt("blob is cut"));
        }
        let s = &self.b[self.at..self.at + n];
        self.at += n;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, Corrupt> {
        Ok(self.take(1)?[0])
    }
    fn bool(&mut self) -> Result<bool, Corrupt> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Corrupt("bad boolean")),
        }
    }
    fn u32(&mut self) -> Result<u32, Corrupt> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| Corrupt("blob is cut"))?))
    }
    fn u64(&mut self) -> Result<u64, Corrupt> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().map_err(|_| Corrupt("blob is cut"))?))
    }
    fn f64(&mut self) -> Result<f64, Corrupt> {
        Ok(f64::from_bits(self.u64()?))
    }
    fn bytes(&mut self) -> Result<Vec<u8>, Corrupt> {
        let n = self.u32()? as usize;
        Ok(self.take(n)?.to_vec())
    }
    fn str(&mut self) -> Result<String, Corrupt> {
        String::from_utf8(self.bytes()?).map_err(|_| Corrupt("text is not UTF-8"))
    }
    fn arr<const N: usize>(&mut self) -> Result<[u8; N], Corrupt> {
        self.take(N)?.try_into().map_err(|_| Corrupt("blob is cut"))
    }
    /// A count of items that each need at least `min_each` bytes: refuses a count the rest of the blob cannot hold.
    fn count(&mut self, min_each: usize) -> Result<usize, Corrupt> {
        let n = self.u32()? as usize;
        if n.checked_mul(min_each.max(1)).is_none_or(|need| need > self.left()) {
            return Err(Corrupt("count exceeds the blob"));
        }
        Ok(n)
    }
    fn opt_bytes(&mut self) -> Result<Option<Vec<u8>>, Corrupt> {
        Ok(if self.bool()? { Some(self.bytes()?) } else { None })
    }
    fn opt_f64(&mut self) -> Result<Option<f64>, Corrupt> {
        Ok(if self.bool()? { Some(self.f64()?) } else { None })
    }
    fn done(&self) -> Result<(), Corrupt> {
        if self.left() == 0 {
            Ok(())
        } else {
            Err(Corrupt("trailing bytes"))
        }
    }
}

// ───── rows ────────────────────────────────────────────────────────────

pub fn encode_rows(rows: &[Row]) -> Vec<u8> {
    let mut w = W::new(ROWS_V1);
    w.u32(rows.len() as u32);
    for r in rows {
        w.str(&r.id);
        w.u8(match r.side {
            Side::Me => 0,
            Side::Peer => 1,
        });
        w.u8(match r.kind {
            RowKind::Text => 0,
            RowKind::Attachment => 1,
            RowKind::System => 2,
        });
        w.str(&r.text);
        w.f64(r.timestamp);
        w.opt_bytes(&r.message_id);
        w.bool(r.attachment.is_some());
        if let Some(a) = &r.attachment {
            w.bytes(&a.attachment_id);
            w.bool(a.sandbox_path.is_some());
            if let Some(p) = &a.sandbox_path {
                w.str(p);
            }
        }
        w.opt_bytes(&r.sender_peer_id);
        w.opt_bytes(&r.group_message_id);
        w.opt_bytes(&r.reply_to);
        w.opt_f64(r.edited_at);
        w.opt_f64(r.deleted_at);
        w.u32(r.reactions.len() as u32);
        for x in &r.reactions {
            w.bytes(&x.reactor);
            w.str(&x.emoji);
            w.f64(x.at);
        }
        w.opt_bytes(&r.ref_id);
        w.opt_f64(r.read_at);
    }
    w.0
}

pub fn decode_rows(b: &[u8]) -> Result<Vec<Row>, Corrupt> {
    let mut r = R::new(b, ROWS_V1)?;
    let n = r.count(30)?;
    let mut rows = Vec::with_capacity(n);
    for _ in 0..n {
        let id = r.str()?;
        let side = match r.u8()? {
            0 => Side::Me,
            1 => Side::Peer,
            _ => return Err(Corrupt("bad side")),
        };
        let kind = match r.u8()? {
            0 => RowKind::Text,
            1 => RowKind::Attachment,
            2 => RowKind::System,
            _ => return Err(Corrupt("bad row kind")),
        };
        let text = r.str()?;
        let timestamp = r.f64()?;
        let message_id = r.opt_bytes()?;
        let attachment = if r.bool()? {
            let attachment_id = r.bytes()?;
            let sandbox_path = if r.bool()? { Some(r.str()?) } else { None };
            Some(Attachment { attachment_id, sandbox_path, ..Attachment::default() })
        } else {
            None
        };
        let sender_peer_id = r.opt_bytes()?;
        let group_message_id = r.opt_bytes()?;
        let reply_to = r.opt_bytes()?;
        let edited_at = r.opt_f64()?;
        let deleted_at = r.opt_f64()?;
        let nr = r.count(16)?;
        let mut reactions = Vec::with_capacity(nr);
        for _ in 0..nr {
            reactions.push(Reaction { reactor: r.bytes()?, emoji: r.str()?, at: r.f64()? });
        }
        let ref_id = r.opt_bytes()?;
        let read_at = r.opt_f64()?;
        rows.push(Row { id, side, kind, text, timestamp, message_id, attachment, sender_peer_id, group_message_id, reply_to, edited_at, deleted_at, reactions, ref_id, read_at });
    }
    r.done()?;
    Ok(rows)
}

// ───── ledger ──────────────────────────────────────────────────────────

pub fn encode_ledger(l: &Ledger) -> Vec<u8> {
    let mut w = W::new(LEDGER_V1);
    w.u32(l.tombstones().len() as u32);
    for t in l.tombstones() {
        w.bytes(&t.scope);
        w.bytes(&t.reference);
        w.bytes(&t.author);
        w.f64(t.expires_at);
    }
    w.u32(l.pending().len() as u32);
    for p in l.pending() {
        w.bytes(&p.scope);
        w.bytes(&p.target);
        w.bytes(&p.author);
        w.u8(p.kind as u8);
        w.bool(p.text.is_some());
        if let Some(t) = &p.text {
            w.str(t);
        }
        w.f64(p.sent_at);
        w.f64(p.expires_at);
    }
    w.0
}

pub fn decode_ledger(b: &[u8]) -> Result<Ledger, Corrupt> {
    let mut r = R::new(b, LEDGER_V1)?;
    let nt = r.count(20)?;
    let mut tombstones = Vec::with_capacity(nt);
    for _ in 0..nt {
        tombstones.push(Tombstone { scope: r.bytes()?, reference: r.bytes()?, author: r.bytes()?, expires_at: r.f64()? });
    }
    let np = r.count(30)?;
    let mut pending = Vec::with_capacity(np);
    for _ in 0..np {
        let scope = r.bytes()?;
        let target = r.bytes()?;
        let author = r.bytes()?;
        let kind = match r.u8()? {
            1 => PendingKind::Edit,
            2 => PendingKind::Delete,
            _ => return Err(Corrupt("bad pending kind")),
        };
        let text = if r.bool()? { Some(r.str()?) } else { None };
        pending.push(Pending { scope, target, author, kind, text, sent_at: r.f64()?, expires_at: r.f64()? });
    }
    r.done()?;
    Ok(Ledger::from_parts(tombstones, pending))
}

// ───── groups ──────────────────────────────────────────────────────────

pub fn encode_group(g: &ChatGroup) -> Vec<u8> {
    let mut w = W::new(GROUP_V1);
    w.raw(&g.id);
    w.str(&g.display_name);
    w.u32(g.members.len() as u32);
    for m in &g.members {
        w.raw(&m.peer_id);
        w.str(&m.display_name);
        w.u8(m.role.wire_byte());
        w.u64(m.joined_at_epoch);
        w.u8(m.status.wire_byte());
        w.bool(m.added_by.is_some());
        if let Some(a) = &m.added_by {
            w.raw(a);
        }
    }
    w.f64(g.created_at);
    w.u64(g.current_epoch);
    w.raw(&g.last_op_digest);
    w.u32(g.pending_ops.len() as u32);
    for op in &g.pending_ops {
        w.bytes(op);
    }
    w.bool(g.my_current_distribution_id.is_some());
    if let Some(d) = &g.my_current_distribution_id {
        w.raw(d);
    }
    w.u32(g.member_distribution_ids.len() as u32);
    for (p, d) in &g.member_distribution_ids {
        w.raw(p);
        w.raw(d);
    }
    w.u32(g.device_distribution_ids.len() as u32);
    for (p, devs) in &g.device_distribution_ids {
        w.raw(p);
        w.u32(devs.len() as u32);
        for (n, d) in devs {
            w.u8(*n);
            w.raw(d);
        }
    }
    w.u32(g.skdm_device_recipients.len() as u32);
    for k in &g.skdm_device_recipients {
        w.raw(&k.peer);
        w.u8(k.device);
    }
    w.u32(g.previous_member_distribution_ids.len() as u32);
    for (p, list) in &g.previous_member_distribution_ids {
        w.raw(p);
        w.u32(list.len() as u32);
        for d in list {
            w.raw(d);
        }
    }
    w.u32(g.sent_since_rotation);
    w.f64(g.last_rotated_at);
    w.u32(g.my_skdm_recipients.len() as u32);
    for p in &g.my_skdm_recipients {
        w.raw(p);
    }
    w.bool(g.pending_invitation);
    w.u32(g.recent_op_digests.len() as u32);
    for (e, d) in &g.recent_op_digests {
        w.u64(*e);
        w.raw(d);
    }
    // A group on version 3 (post-quantum signatures, PROTOCOL 13.10) says so in one more byte; a version 2 group is written exactly
    // as before, and a blob without the byte is a version 2 group.
    if g.pq {
        w.bool(true);
    }
    w.0
}

pub fn decode_group(b: &[u8]) -> Result<ChatGroup, Corrupt> {
    let mut r = R::new(b, GROUP_V1)?;
    let id = r.arr::<16>()?;
    let display_name = r.str()?;
    let nm = r.count(33 + 4 + 1 + 8 + 1 + 1)?;
    let mut members = Vec::with_capacity(nm);
    for _ in 0..nm {
        let peer_id = r.arr::<33>()?;
        let display_name = r.str()?;
        let role = GroupRole::from_wire_byte(r.u8()?).ok_or(Corrupt("bad role"))?;
        let joined_at_epoch = r.u64()?;
        let status = MemberStatus::from_wire_byte(r.u8()?).ok_or(Corrupt("bad member status"))?;
        let added_by = if r.bool()? { Some(r.arr::<33>()?) } else { None };
        members.push(GroupMember { peer_id, display_name, role, joined_at_epoch, status, added_by });
    }
    let created_at = r.f64()?;
    let current_epoch = r.u64()?;
    let last_op_digest = r.arr::<32>()?;
    let np = r.count(4)?;
    let mut pending_ops = Vec::with_capacity(np);
    for _ in 0..np {
        pending_ops.push(r.bytes()?);
    }
    let my_current_distribution_id = if r.bool()? { Some(r.arr::<16>()?) } else { None };
    let n = r.count(33 + 16)?;
    let mut member_distribution_ids = BTreeMap::new();
    for _ in 0..n {
        member_distribution_ids.insert(r.arr::<33>()?, r.arr::<16>()?);
    }
    let n = r.count(33 + 4)?;
    let mut device_distribution_ids = BTreeMap::new();
    for _ in 0..n {
        let p = r.arr::<33>()?;
        let nd = r.count(17)?;
        let mut devs = BTreeMap::new();
        for _ in 0..nd {
            devs.insert(r.u8()?, r.arr::<16>()?);
        }
        device_distribution_ids.insert(p, devs);
    }
    let n = r.count(34)?;
    let mut skdm_device_recipients = BTreeSet::new();
    for _ in 0..n {
        skdm_device_recipients.insert(DeviceChainKey { peer: r.arr::<33>()?, device: r.u8()? });
    }
    let n = r.count(33 + 4)?;
    let mut previous_member_distribution_ids = BTreeMap::new();
    for _ in 0..n {
        let p = r.arr::<33>()?;
        let nl = r.count(16)?;
        let mut list = Vec::with_capacity(nl);
        for _ in 0..nl {
            list.push(r.arr::<16>()?);
        }
        previous_member_distribution_ids.insert(p, list);
    }
    let sent_since_rotation = r.u32()?;
    let last_rotated_at = r.f64()?;
    let n = r.count(33)?;
    let mut my_skdm_recipients = BTreeSet::new();
    for _ in 0..n {
        my_skdm_recipients.insert(r.arr::<33>()?);
    }
    let pending_invitation = r.bool()?;
    let n = r.count(8 + 32)?;
    let mut recent_op_digests = BTreeMap::new();
    for _ in 0..n {
        recent_op_digests.insert(r.u64()?, r.arr::<32>()?);
    }
    let pq = if r.left() > 0 { r.bool()? } else { false };
    r.done()?;
    Ok(ChatGroup {
        id,
        display_name,
        members,
        created_at,
        current_epoch,
        last_op_digest,
        pending_ops,
        my_current_distribution_id,
        member_distribution_ids,
        device_distribution_ids,
        skdm_device_recipients,
        previous_member_distribution_ids,
        sent_since_rotation,
        last_rotated_at,
        my_skdm_recipients,
        pending_invitation,
        recent_op_digests,
        undo: Default::default(),
        head_records: Default::default(),
        pq,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_row(i: u8) -> Row {
        Row {
            id: format!("row{i}"),
            side: if i % 2 == 0 { Side::Me } else { Side::Peer },
            kind: if i == 3 { RowKind::Attachment } else { RowKind::Text },
            text: format!("text \u{1F600} {i}"),
            timestamp: 1_700_000_000.5 + f64::from(i),
            message_id: Some(vec![i; 16]),
            attachment: (i == 3).then(|| Attachment { attachment_id: vec![9; 16], sandbox_path: Some("a/b".into()), ..Attachment::default() }),
            sender_peer_id: (i == 1).then(|| vec![2; 33]),
            group_message_id: (i == 1).then(|| vec![3; 16]),
            reply_to: (i == 2).then(|| vec![4; 16]),
            edited_at: (i == 2).then_some(1.5),
            deleted_at: (i == 4).then_some(2.5),
            reactions: vec![Reaction { reactor: vec![], emoji: "\u{1F44D}".into(), at: 3.0 }, Reaction { reactor: vec![5; 33], emoji: String::new(), at: 4.0 }],
            ref_id: (i == 1).then(|| vec![6; 16]),
            read_at: (i == 0).then_some(7.0),
        }
    }

    #[test]
    fn rows_roundtrip() {
        let rows: Vec<Row> = (0..6).map(sample_row).collect();
        assert_eq!(decode_rows(&encode_rows(&rows)).unwrap(), rows);
        assert_eq!(decode_rows(&encode_rows(&[])).unwrap(), Vec::<Row>::new());
    }

    #[test]
    fn ledger_roundtrip() {
        let l = Ledger::from_parts(
            vec![Tombstone { scope: vec![1; 33], reference: vec![2; 16], author: vec![1; 33], expires_at: 99.0 }],
            vec![Pending { scope: vec![1; 33], target: vec![3; 16], author: vec![1; 33], kind: PendingKind::Edit, text: Some("x".into()), sent_at: 5.0, expires_at: 100.0 }],
        );
        assert_eq!(decode_ledger(&encode_ledger(&l)).unwrap(), l);
    }

    #[test]
    fn group_roundtrip() {
        let mut g = ChatGroup {
            id: [1; 16],
            display_name: "Team".into(),
            members: vec![
                GroupMember { peer_id: [2; 33], display_name: "A".into(), role: GroupRole::Admin, joined_at_epoch: 0, status: MemberStatus::Active, added_by: None },
                GroupMember { peer_id: [3; 33], display_name: String::new(), role: GroupRole::Member, joined_at_epoch: 4, status: MemberStatus::PendingSkdm, added_by: Some([2; 33]) },
            ],
            created_at: 10.0,
            current_epoch: 7,
            last_op_digest: [8; 32],
            pending_ops: vec![vec![1, 2, 3]],
            my_current_distribution_id: Some([9; 16]),
            member_distribution_ids: BTreeMap::from([([2; 33], [4; 16])]),
            device_distribution_ids: BTreeMap::from([([2; 33], BTreeMap::from([(2u8, [5; 16])]))]),
            skdm_device_recipients: BTreeSet::from([DeviceChainKey { peer: [2; 33], device: 2 }]),
            previous_member_distribution_ids: BTreeMap::from([([2; 33], vec![[6; 16], [7; 16]])]),
            sent_since_rotation: 3,
            last_rotated_at: 11.0,
            my_skdm_recipients: BTreeSet::from([[2; 33]]),
            pending_invitation: false,
            recent_op_digests: BTreeMap::from([(7u64, [8; 32])]),
            undo: Default::default(),
            head_records: Default::default(),
            pq: false,
        };
        assert_eq!(decode_group(&encode_group(&g)).unwrap(), g);
        let plain = encode_group(&g);
        g.pq = true;
        assert_eq!(decode_group(&encode_group(&g)).unwrap(), g);
        assert_eq!(encode_group(&g).len(), plain.len() + 1, "version 2 groups are written exactly as before");
        g.pq = false;
        g.my_current_distribution_id = None;
        assert_eq!(decode_group(&encode_group(&g)).unwrap(), g);
    }

    #[test]
    fn damaged_blobs_are_refused_not_trusted() {
        let rows: Vec<Row> = (0..6).map(sample_row).collect();
        let good = encode_rows(&rows);
        // Every cut of the blob fails, none panics.
        for n in 0..good.len() {
            assert!(decode_rows(&good[..n]).is_err(), "cut at {n}");
        }
        // A count that promises more than the blob holds.
        let mut huge = vec![ROWS_V1];
        huge.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(decode_rows(&huge).is_err());
        // Wrong type byte and trailing garbage.
        assert!(decode_group(&good).is_err());
        let mut extra = good.clone();
        extra.push(0);
        assert!(decode_rows(&extra).is_err());
        // Random flips never panic.
        for i in 0..good.len() {
            let mut b = good.clone();
            b[i] ^= 0xff;
            let _ = decode_rows(&b);
        }
    }
}
