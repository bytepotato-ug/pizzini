//! What one commit costs when one row is added to a conversation of N rows (docs/ANDROID.md 3.6, open risk (c)).
//!
//! The messenger hands a changed conversation out whole (`Logs::take_changes` clones it) and the store compares a 16 byte
//! fingerprint per row with what it wrote before, writing only the row that changed. So the cost has a part that is linear
//! in N (clone, fingerprints) and a part that is not (one row, one transaction). The test prints both; it asserts only
//! that a single commit stays far below a second on 10,000 rows.
//!
//! `cargo test -p pizzini-storage --test commit_cost -- --nocapture`

use std::time::Instant;

use pizzini_client_core::actions::{ChatLog, Row, RowKind, Side};
use pizzini_client_core::messenger::{Contact, ReadReceiptsMode};
use pizzini_client_core::state::StateView;
use pizzini_storage::Store;

fn id33(b: u8) -> Vec<u8> {
    let mut v = vec![0x05];
    v.extend_from_slice(&[b; 32]);
    v
}

fn contact(b: u8) -> Contact {
    Contact {
        identity: id33(b),
        blocked: false,
        session_established: true,
        outbound_chain: None,
        peer_verify_key: None,
        last_bundle_served_at: None,
        last_chain_served_at: None,
        ttl_seconds: 3600,
        display_name: format!("Contact {b}"),
        read_receipts: ReadReceiptsMode::FollowDefault,
    }
}

fn row(i: u64) -> Row {
    let mut id = [0u8; 16];
    id[..8].copy_from_slice(&i.to_be_bytes());
    Row {
        id: id.iter().map(|b| format!("{b:02x}")).collect(),
        side: if i % 2 == 0 { Side::Me } else { Side::Peer },
        kind: RowKind::Text,
        text: format!("message number {i}, a sentence of typical length for a chat message"),
        timestamp: 1_700_000_000.0 + i as f64,
        message_id: Some(vec![(i % 251) as u8; 16]),
        ..Row::default()
    }
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

#[test]
fn one_commit_for_one_new_row_by_conversation_size() {
    let dir = tempfile::tempdir().unwrap();
    println!("rows | clone of the log (ms) | commit of one new row (ms) | commit of nothing new (ms)");
    let mut at_10k = 0.0;
    for n in [100u64, 1_000, 10_000, 50_000] {
        let store = Store::open(&dir.path().join(format!("c{n}.db")), &[7u8; 32]).unwrap();
        let mut log = ChatLog { rows: (0..n).map(row).collect() };
        let first = StateView { contacts: vec![contact(1)], logs: vec![(id33(1), Some(log.clone()))], ..StateView::default() };
        store.commit_state(Some(b"snapshot"), &first).unwrap();
        let (mut clones, mut commits, mut idle) = (Vec::new(), Vec::new(), Vec::new());
        for k in 0..9u64 {
            log.rows.push(row(n + k));
            let t = Instant::now();
            let handed_out = log.clone();
            clones.push(t.elapsed().as_secs_f64() * 1000.0);
            let view = StateView { contacts: vec![contact(1)], logs: vec![(id33(1), Some(handed_out.clone()))], ..StateView::default() };
            let t = Instant::now();
            store.commit_state(Some(b"snapshot"), &view).unwrap();
            commits.push(t.elapsed().as_secs_f64() * 1000.0);
            // The same log again, nothing changed in it (a flush that finds the conversation dirty but equal).
            let t = Instant::now();
            store.commit_state(None, &view).unwrap();
            idle.push(t.elapsed().as_secs_f64() * 1000.0);
        }
        let (c, m, i) = (median(clones), median(commits), median(idle));
        println!("{n:>6} | {c:>8.2} | {m:>8.2} | {i:>8.2}");
        if n == 10_000 {
            at_10k = c + m;
        }
    }
    assert!(at_10k < 1000.0, "a commit on 10,000 rows took {at_10k} ms");
}
