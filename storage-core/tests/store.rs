//! The store on its own (no relay): what a commit writes is what `load_all` reads back after a restart, an unchanged
//! commit writes nothing, a failed commit changes nothing, and the file the Rust store wrote is the one the Swift code
//! reads (`tests/fixtures/rust`, read by `StorageFixtureTests.readsRustDatabase`).

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::*;
use pizzini_client_core::actions::{Attachment, ChatLog, Reaction, Row, RowKind, Side};
use pizzini_client_core::group::{ChatGroup, GroupMember, GroupRole, MemberStatus};
use pizzini_client_core::ledger::{Ledger, Pending, PendingKind, Tombstone};
use pizzini_client_core::messenger::{Contact, ReadReceiptsMode};
use pizzini_client_core::outbox::{Companion, OutboxEntry};
use pizzini_client_core::refresh::LogKind;
use pizzini_client_core::state::{StateSink, StateView};
use pizzini_client_core::token;
use pizzini_storage::{repo, Database, Error, Store};

const K: [u8; 32] = [3u8; 32];

fn id33(b: u8) -> Vec<u8> {
    let mut v = vec![0x05];
    v.extend_from_slice(&[b; 32]);
    v
}

fn chain(seed: u8) -> token::Chain {
    token::Chain { chain_id: [seed; 16], seed: [seed.wrapping_add(1); 32], length: 100, root: [seed.wrapping_add(2); 32], next_index: 7, version: 0 }
}

fn contact(b: u8) -> Contact {
    Contact {
        identity: id33(b),
        blocked: b % 2 == 0,
        session_established: true,
        outbound_chain: Some(chain(b)),
        peer_verify_key: Some(vec![b; 33]),
        last_bundle_served_at: Some(1_700_000_100.5),
        last_chain_served_at: Some(1_700_000_200.0),
        ttl_seconds: 3600 * u32::from(b),
        display_name: format!("Contact {b}"),
        read_receipts: match b % 3 {
            0 => ReadReceiptsMode::FollowDefault,
            1 => ReadReceiptsMode::AlwaysOn,
            _ => ReadReceiptsMode::AlwaysOff,
        },
    }
}

fn row(n: u8, scope_is_group: bool) -> Row {
    Row {
        id: format!("{:02x}", if scope_is_group { n + 0x80 } else { n }).repeat(16),
        side: if n % 2 == 0 { Side::Me } else { Side::Peer },
        kind: match n % 3 {
            0 => RowKind::Text,
            1 => RowKind::Attachment,
            _ => RowKind::System,
        },
        text: format!("text {n} äöü 😀"),
        timestamp: 1_700_000_000.0 + f64::from(n) + 0.25,
        message_id: Some(vec![n; 16]),
        attachment: (n % 3 == 1).then(|| Attachment {
            attachment_id: vec![n; 16],
            sandbox_path: Some(format!("files/{n}")),
            filename: format!("f{n}.txt"),
            byte_size: 1234,
            mime: "text/plain".into(),
            tier: "textFamily".into(),
            is_inbound: true,
        }),
        sender_peer_id: scope_is_group.then(|| id33(n)),
        group_message_id: scope_is_group.then(|| vec![n; 16]),
        reply_to: (n > 3).then(|| vec![n - 1; 32]),
        edited_at: (n % 4 == 0).then_some(1_700_000_500.0),
        deleted_at: None,
        reactions: vec![Reaction { reactor: Vec::new(), emoji: "👍".into(), at: 1_700_000_300.0 }, Reaction { reactor: id33(9), emoji: "🎉".into(), at: 1_700_000_301.5 }],
        ref_id: scope_is_group.then(|| vec![n; 32]),
        read_at: (n % 2 == 0).then_some(1_700_000_400.0),
    }
}

fn group(b: u8) -> ChatGroup {
    let members: Vec<GroupMember> = (1..=3)
        .map(|i| GroupMember {
            peer_id: id33(i).try_into().unwrap(),
            display_name: format!("m{i}"),
            role: if i == 1 { GroupRole::Admin } else { GroupRole::Member },
            joined_at_epoch: u64::from(i),
            status: match i {
                1 => MemberStatus::Active,
                2 => MemberStatus::PendingSkdm,
                _ => MemberStatus::Removed,
            },
            added_by: (i > 1).then(|| id33(1).try_into().unwrap()),
        })
        .collect();
    let mut dist = BTreeMap::new();
    dist.insert(<[u8; 33]>::try_from(id33(1)).unwrap(), [0xa1u8; 16]);
    let mut dev = BTreeMap::new();
    dev.insert(<[u8; 33]>::try_from(id33(2)).unwrap(), BTreeMap::from([(2u8, [0xb2u8; 16]), (5u8, [0xb5u8; 16])]));
    let mut digests = BTreeMap::new();
    digests.insert(3u64, [0xd3u8; 32]);
    digests.insert(u64::MAX - 1, [0xdfu8; 32]);
    ChatGroup {
        id: [b; 16],
        display_name: format!("Group {b}"),
        members,
        created_at: 1_699_999_999.0,
        current_epoch: u64::MAX - 1,
        last_op_digest: [0x77; 32],
        pending_ops: vec![vec![1, 2, 3], vec![4, 5, 6, 7]],
        my_current_distribution_id: Some([0xc0; 16]),
        member_distribution_ids: dist,
        device_distribution_ids: dev,
        skdm_device_recipients: BTreeSet::new(),
        previous_member_distribution_ids: BTreeMap::new(),
        sent_since_rotation: 12,
        last_rotated_at: 1_700_000_000.0,
        my_skdm_recipients: BTreeSet::from([<[u8; 33]>::try_from(id33(1)).unwrap(), <[u8; 33]>::try_from(id33(2)).unwrap()]),
        pending_invitation: true,
        recent_op_digests: digests,
        undo: Default::default(),
        head_records: Default::default(),
        pq: b % 2 == 1,
    }
}

fn outbox(n: u8) -> OutboxEntry {
    let mut e = OutboxEntry::new([n; 16], id33(1), vec![n; 300], vec![n; 52], 86_400.0, 1_700_000_000.0 + f64::from(n));
    e.retries = 2;
    e.relayed_at = Some(1_700_000_010.0);
    e.attachment_id = (n == 2).then(|| vec![9; 16]);
    e.chunk_index = (n == 2).then_some(1);
    e.chunk_count = (n == 2).then_some(3);
    e.group_message_id = (n == 3).then(|| vec![8; 16]);
    e.recipient_device = (n == 3).then_some(2);
    e.companions = (n == 3).then(|| vec![Companion { device: 2, sealed: vec![1, 2, 3], token: vec![4; 52] }]);
    e.delivered_at = (n == 1).then_some(1_700_000_020.0);
    e
}

fn ledger() -> Ledger {
    Ledger::from_parts(
        vec![Tombstone { scope: id33(1), reference: vec![5; 32], author: id33(1), expires_at: 1_700_100_000.0 }],
        vec![
            Pending { scope: id33(1), target: vec![6; 32], author: id33(1), kind: PendingKind::Edit, text: Some("new".into()), sent_at: 1_700_000_000.0, expires_at: 1_700_100_000.0 },
            Pending { scope: id33(1), target: vec![7; 32], author: id33(1), kind: PendingKind::Delete, text: None, sent_at: 1_700_000_001.0, expires_at: 1_700_100_001.0 },
        ],
    )
}

fn full_view() -> StateView {
    let g = group(1);
    StateView {
        contacts: vec![contact(1), contact(2), contact(3)],
        outbox: vec![outbox(1), outbox(2), outbox(3)],
        refresh_log: vec![(id33(1), LogKind::Initiated, 1_700_000_050.0), (id33(1), LogKind::RowShown, 1_700_000_060.0)],
        groups: Some(vec![g.clone()]),
        logs: vec![
            (id33(1), Some(ChatLog { rows: (1..=6).map(|n| row(n, false)).collect() })),
            (g.id.to_vec(), Some(ChatLog { rows: (1..=4).map(|n| row(n, true)).collect() })),
        ],
        ledger: Some(ledger()),
        devices: None,
        chain_refresh_served: Vec::new(),
        issued: Vec::new(),
    }
}

/// `now` for the store: refresh log rows older than two days are pruned, so the test clock sits right after the data.
fn open(path: &std::path::Path) -> Store {
    Store::open_with_clock(path, &K, Box::new(|| 1_700_000_100_000)).unwrap()
}

#[test]
fn what_a_commit_writes_is_what_load_reads_after_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("p.db");
    let view = full_view();
    {
        let s = open(&path);
        s.load_all().unwrap();
        s.commit_state(Some(b"libsignal snapshot"), &view).unwrap();
    }
    let s = open(&path);
    let l = s.load_all().unwrap();
    assert_eq!(l.device_store.as_deref(), Some(&b"libsignal snapshot"[..]));
    let mut want = view.contacts.clone();
    want.sort_by(|a, b| a.identity.cmp(&b.identity));
    let mut got = l.contacts.clone();
    got.sort_by(|a, b| a.identity.cmp(&b.identity));
    assert_eq!(got, want);
    let mut ob = l.outbox.clone();
    ob.sort_by_key(|e| e.message_id);
    assert_eq!(ob, view.outbox);
    assert_eq!(l.groups, view.groups.clone().unwrap());
    assert_eq!(l.ledger, ledger());
    assert_eq!(l.refresh_log.len(), 2);
    let mut logs = l.logs.clone();
    logs.sort_by(|a, b| a.0.cmp(&b.0));
    let mut want_logs: Vec<_> = view.logs.iter().map(|(s, l)| (s.clone(), l.clone().unwrap())).collect();
    want_logs.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(logs, want_logs);
    // The iOS side columns that Rust does not own got the defaults a fresh iOS row gets.
    s.with_db(|db| {
        let via: String = db.conn().query_row("SELECT added_via FROM contacts LIMIT 1", [], |r| r.get(0)).unwrap();
        assert_eq!(via, "unknown");
        let n: i64 = db.conn().query_row("SELECT count(*) FROM blocked_identities", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 1, "only contact 2 is blocked");
        Ok(())
    })
    .unwrap();
}

#[test]
fn an_unchanged_commit_writes_no_row() {
    let dir = tempfile::tempdir().unwrap();
    let s = open(&dir.path().join("p.db"));
    s.load_all().unwrap();
    let view = full_view();
    s.commit_state(None, &view).unwrap();
    let before = s.with_db(|db| Ok(db.conn().total_changes())).unwrap();
    // Everything again, as the messenger hands out contacts, outbox and the refresh log on every commit.
    let again = StateView { groups: None, logs: Vec::new(), ledger: None, ..view.clone() };
    s.commit_state(None, &again).unwrap();
    let after = s.with_db(|db| Ok(db.conn().total_changes())).unwrap();
    assert_eq!(after, before, "no row was written for state that did not change");
    // One changed outbox entry writes one row.
    let mut changed = again.clone();
    changed.outbox[0].retries += 1;
    s.commit_state(None, &changed).unwrap();
    let after2 = s.with_db(|db| Ok(db.conn().total_changes())).unwrap();
    // The row, plus the one change the rollback trigger makes to the generation in `meta` (`rollback.rs`).
    assert_eq!(after2 - after, 2);
}

#[test]
fn a_changed_row_a_removed_row_and_a_removed_outbox_entry_are_applied() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("p.db");
    let s = open(&path);
    s.load_all().unwrap();
    let mut view = full_view();
    s.commit_state(None, &view).unwrap();
    // Edit row 2, drop row 6, add a reaction to row 1; drop outbox entry 3.
    let log = view.logs[0].1.as_mut().unwrap();
    log.rows[1].text = "edited".into();
    log.rows[1].edited_at = Some(1_700_000_900.0);
    log.rows.pop();
    log.rows[0].reactions.push(Reaction { reactor: id33(4), emoji: "❤".into(), at: 1_700_000_800.0 });
    view.outbox.remove(2);
    let delta = StateView { logs: vec![view.logs[0].clone()], groups: None, ledger: None, ..view.clone() };
    s.commit_state(None, &delta).unwrap();
    drop(s);
    let l = open(&path).load_all().unwrap();
    let log = l.logs.iter().find(|(s, _)| *s == id33(1)).unwrap();
    assert_eq!(log.1, view.logs[0].1.clone().unwrap());
    assert_eq!(l.outbox.len(), 2);
}

#[test]
fn a_removed_group_takes_its_rows_with_it() {
    let dir = tempfile::tempdir().unwrap();
    let s = open(&dir.path().join("p.db"));
    s.load_all().unwrap();
    s.commit_state(None, &full_view()).unwrap();
    let gone = StateView { groups: Some(Vec::new()), logs: vec![(vec![1u8; 16], None)], ..Default::default() };
    // `Default` has no contacts: contacts are never deleted by absence.
    s.commit_state(None, &gone).unwrap();
    let l = s.load_all().unwrap();
    assert!(l.groups.is_empty());
    assert!(!l.logs.iter().any(|(sc, _)| sc.len() == 16));
    assert_eq!(l.contacts.len(), 3, "contacts survive a view that does not list them");
    s.with_db(|db| {
        let n: i64 = db.conn().query_row("SELECT count(*) FROM group_members", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 0, "members cascade with the group");
        Ok(())
    })
    .unwrap();
}

#[test]
fn a_failed_commit_changes_nothing_and_the_next_one_writes_it_all() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("p.db");
    let s = open(&path);
    s.load_all().unwrap();
    // Make the outbox insert fail, in the middle of the transaction (after the contacts were written).
    s.with_db(|db| {
        db.conn().execute_batch("CREATE TRIGGER block_outbox BEFORE INSERT ON outbox BEGIN SELECT RAISE(ABORT, 'no'); END;").unwrap();
        Ok(())
    })
    .unwrap();
    let view = full_view();
    assert!(!s.commit(Some(b"snap"), &view), "the sink says no");
    s.with_db(|db| {
        for t in ["contacts", "messages", "groups", "outbox", "action_tombstones", "session_refresh_log", "device_store"] {
            let n: i64 = db.conn().query_row(&format!("SELECT count(*) FROM {t}"), [], |r| r.get(0)).unwrap();
            assert_eq!(n, 0, "{t} is empty after the rollback");
        }
        db.conn().execute_batch("DROP TRIGGER block_outbox;").unwrap();
        Ok(())
    })
    .unwrap();
    assert!(s.commit(Some(b"snap"), &view), "the same state commits once the fault is gone");
    let l = open(&path).load_all().unwrap();
    assert_eq!(l.outbox.len(), 3);
    assert_eq!(l.contacts.len(), 3);
}

#[test]
fn a_log_for_an_identity_that_is_no_contact_is_skipped_not_fatal() {
    let dir = tempfile::tempdir().unwrap();
    let s = open(&dir.path().join("p.db"));
    s.load_all().unwrap();
    let view = StateView { logs: vec![(id33(77), Some(ChatLog { rows: vec![row(1, false)] }))], ..Default::default() };
    assert!(s.commit(None, &view));
    assert!(s.load_all().unwrap().logs.is_empty());
}

#[test]
fn row_ids_of_every_origin_map_to_16_bytes_and_back() {
    // 32 hex digits: the bytes themselves.
    let id = "00112233445566778899aabbccddeeff";
    assert_eq!(repo::row_id_from_bytes(&repo::row_id_bytes(id)), id);
    // 24 hex digits (the interim Android persistence): padded with four zero bytes, stable.
    let legacy = "00112233445566778899aabb";
    assert_eq!(repo::row_id_from_bytes(&repo::row_id_bytes(legacy)), format!("{legacy}00000000"));
    // Anything else: hashed, stable, 16 bytes.
    assert_eq!(repo::row_id_bytes("not hex"), repo::row_id_bytes("not hex"));
    assert_ne!(repo::row_id_bytes("not hex"), repo::row_id_bytes("not hex either"));
}

#[test]
fn rekey_keeps_every_row_and_the_old_key_stops_working() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("p.db");
    let s = open(&path);
    s.load_all().unwrap();
    s.commit_state(Some(b"snap"), &full_view()).unwrap();
    s.rekey(&[4u8; 32]).unwrap();
    drop(s);
    assert!(matches!(Database::open(&path, &K), Err(Error::WrongKeyOrNotADatabase)));
    let l = Store::open(&path, &[4u8; 32]).unwrap().load_all().unwrap();
    assert_eq!(l.contacts.len(), 3);
    assert_eq!(l.logs.len(), 2);
}

#[test]
fn a_database_from_a_newer_build_is_refused_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("p.db");
    {
        let s = open(&path);
        s.with_db(|db| {
            db.conn().execute_batch("PRAGMA user_version = 99;").unwrap();
            Ok(())
        })
        .unwrap();
    }
    assert!(matches!(Store::open(&path, &K), Err(Error::NewerThanCode { on_disk: 99, code: 7 })));
    assert_eq!(pizzini_storage::schema::user_version(Database::open(&path, &K).unwrap().conn()).unwrap(), 99);
}

/// Writes the database the Swift test `readsRustDatabase` reads. Run by hand when the data or the schema changes:
/// `cargo test -p pizzini-storage --test store -- --ignored write_rust_fixture_for_swift`.
#[test]
#[ignore]
fn write_rust_fixture_for_swift() {
    let dir = rust_fixtures();
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("rust_v6.db");
    for f in [&path, &dir.join("rust_v6.db-wal"), &dir.join("rust_v6.db-shm")] {
        let _ = std::fs::remove_file(f);
    }
    let s = Store::open_with_clock(&path, &key(), Box::new(|| 1_700_000_100_000)).unwrap();
    s.load_all().unwrap();
    // iOS only parts of a Rust database: the iOS code expects a settings row only if it wrote one, so none is made.
    s.commit_state(Some(b"libsignal snapshot written by Rust"), &full_view()).unwrap();
    s.meta_put("pizzini.writer", b"rust").unwrap();
    s.with_db(|db| db.checkpoint_truncate()).unwrap();
    let dumped = s.with_db(|db| Ok(dump(db))).unwrap();
    drop(s);
    for f in ["rust_v6.db-wal", "rust_v6.db-shm"] {
        assert!(!dir.join(f).exists(), "{f} must not be left behind");
    }
    std::fs::write(dir.join("rust_v6.dump.json"), serde_json::to_string_pretty(&dumped).unwrap()).unwrap();
}
