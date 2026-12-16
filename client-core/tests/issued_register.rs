//! The register of issued chains inside a running messenger: it is part of the state a sink is handed (whole, ordered by
//! chain id), rows past their time leave with the next commit, a messenger without a sink (the fallback storage of the Android
//! app) keeps the register in memory and never fails because of it, and importing what a store kept changes nothing to save.

mod common;

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::fast_timing;
use pizzini_client_core::client::{Client, ClientConfig};
use pizzini_client_core::connector::{ConnectFuture, Connector};
use pizzini_client_core::fleet::RelayDescriptor;
use pizzini_client_core::issued::{ChainState, IssuedChain, REVOKED_TTL_MS, SUPERSEDED_TTL_MS};
use pizzini_client_core::messenger::{Clock, Messenger, MessengerConfig, Persister, StoreSigner};
use pizzini_client_core::state::{StateSink, StateView};
use pizzini_client_core::token::Chain;
use pizzini_crypto_core::DeviceStore;

/// Never connects: the register needs no relay.
struct Refusing;

impl Connector for Refusing {
    fn connect<'a>(&'a self, _relay: &'a RelayDescriptor) -> ConnectFuture<'a> {
        Box::pin(async { Err(io::Error::new(io::ErrorKind::ConnectionRefused, "no relay in this test")) })
    }
}

struct Snap;

impl Persister for Snap {
    fn persist(&self, snapshot: &[u8]) -> bool {
        !snapshot.is_empty()
    }
}

#[derive(Default)]
struct Keep(Mutex<Option<StateView>>);

impl StateSink for Keep {
    fn commit(&self, _snapshot: Option<&[u8]>, view: &StateView) -> bool {
        *self.0.lock().unwrap() = Some(view.clone());
        true
    }
}

impl Keep {
    fn last(&self) -> StateView {
        self.0.lock().unwrap().clone().expect("a commit happened")
    }
}

fn messenger() -> (Messenger, Arc<AtomicU64>) {
    let store = Arc::new(Mutex::new(DeviceStore::fresh().unwrap()));
    let (id, vk) = {
        let s = store.lock().unwrap();
        (s.identity_public_bytes(), s.delivery_token_verify_key_bytes().unwrap())
    };
    let (client, events) = Client::new(ClientConfig {
        peer_id: id,
        verify_key: vk,
        device_id: 1,
        hello_version: 3,
        signer: Arc::new(StoreSigner::new(store.clone())),
        relays: vec![RelayDescriptor::new("r", "r", 1)],
        connector: Arc::new(Refusing),
        timing: fast_timing(),
        event_capacity: 16,
    })
    .expect("client config");
    let clock = Arc::new(AtomicU64::new(1_800_000_000));
    let c2 = clock.clone();
    let clk: Clock = Arc::new(move || c2.load(Ordering::SeqCst) as f64);
    let cfg = MessengerConfig { clock: clk, tick_interval: None, decoy_delay: (Duration::from_secs(60), Duration::from_secs(61)), ..MessengerConfig::default() };
    let (m, _rx) = Messenger::start(Arc::new(client), events, store, Arc::new(Snap), cfg).expect("messenger");
    (m, clock)
}

fn who(n: u8) -> Vec<u8> {
    let mut v = vec![0x05];
    v.extend_from_slice(&[n; 32]);
    v
}

fn chain(n: u8) -> Chain {
    Chain { chain_id: [n; 16], seed: [n; 32], length: 16384, root: [n ^ 0x77; 32], next_index: 1, version: 1 }
}

#[tokio::test]
async fn without_a_sink_the_register_lives_in_memory_and_nothing_fails() {
    let (m, _clock) = messenger();
    m.issued_record(&chain(1), &who(1), 1);
    m.issued_record(&chain(2), &who(1), 1);
    let r = m.issued_supersede(&who(1), 1, &[2; 16]);
    assert_eq!(r.superseded, vec![[1u8; 16]]);
    assert_eq!(m.issued_revoke_contact(&who(1)).len(), 2);
    assert!(m.flush_state(), "no sink: nothing to save, and no failure");
    let rows = m.issued_chains();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|r| r.state == ChainState::Revoked));
}

#[tokio::test]
async fn a_sink_gets_the_whole_register_in_order_and_aged_rows_leave() {
    let (m, clock) = messenger();
    let sink = Arc::new(Keep::default());
    m.set_sink(sink.clone());
    m.issued_record(&chain(9), &who(2), 1);
    m.issued_record(&chain(3), &who(1), 1);
    m.issued_record(&chain(4), &who(1), 1);
    m.issued_supersede(&who(1), 1, &[4; 16]);
    assert!(m.flush_state());
    let ids: Vec<u8> = sink.last().issued.iter().map(|r| r.base_chain_id[0]).collect();
    assert_eq!(ids, vec![3, 4, 9], "ordered by chain id");
    let by = |view: &StateView, n: u8| view.issued.iter().find(|r| r.base_chain_id[0] == n).map(|r| r.state);
    assert_eq!(by(&sink.last(), 3), Some(ChainState::Superseded));
    assert_eq!(by(&sink.last(), 4), Some(ChainState::Active));
    // The seed is not part of a row, only the root.
    let row = sink.last().issued.iter().find(|r| r.base_chain_id[0] == 3).cloned().unwrap();
    assert_eq!(row.root, [3u8 ^ 0x77; 32]);
    assert_eq!(row.issued_at, 1_800_000_000_000);
    // Seven days later the superseded row is gone from the next commit, the active one stays.
    clock.fetch_add((SUPERSEDED_TTL_MS / 1000) as u64 + 1, Ordering::SeqCst);
    assert!(m.flush_state());
    assert_eq!(sink.last().issued.iter().map(|r| r.base_chain_id[0]).collect::<Vec<_>>(), vec![4, 9]);
    // A revoked row stays for 90 days.
    m.issued_revoke_contact(&who(2));
    clock.fetch_add((REVOKED_TTL_MS / 1000) as u64 - 10, Ordering::SeqCst);
    assert!(m.flush_state());
    assert_eq!(by(&sink.last(), 9), Some(ChainState::Revoked));
    clock.fetch_add(20, Ordering::SeqCst);
    assert!(m.flush_state());
    assert_eq!(by(&sink.last(), 9), None);
}

#[tokio::test]
async fn importing_a_stored_register_hands_it_back_unchanged() {
    let (m, _clock) = messenger();
    let rows: Vec<IssuedChain> = (1..=3u8)
        .map(|n| {
            let mut r = IssuedChain::new([n; 16], who(n), n, [n; 32], 16384, 1, 1_799_999_999_000);
            r.state = if n == 2 { ChainState::Superseded } else { ChainState::Active };
            r
        })
        .collect();
    m.import_issued(rows.clone());
    assert_eq!(m.issued_chains(), rows);
    let sink = Arc::new(Keep::default());
    m.set_sink(sink.clone());
    assert!(m.flush_state());
    assert_eq!(sink.last().issued, rows);
}

#[tokio::test]
async fn the_register_goes_through_a_real_store_and_back_after_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("reg.db");
    let key = [8u8; 32];
    let (m, clock) = messenger();
    let store = Arc::new(pizzini_storage::Store::open(&path, &key).unwrap());
    store.load_all().unwrap().apply_to(&m).unwrap();
    m.set_sink(store.clone());
    m.issued_record(&chain(1), &who(1), 1);
    m.issued_record(&chain(2), &who(1), 1);
    m.issued_supersede(&who(1), 1, &[2; 16]);
    assert!(m.flush_state());
    let written = m.issued_chains();
    assert_eq!(written.len(), 2);
    // A restart: a new messenger takes over what the store kept.
    let (m2, _) = messenger();
    let again = pizzini_storage::Store::open(&path, &key).unwrap();
    again.load_all().unwrap().apply_to(&m2).unwrap();
    assert_eq!(m2.issued_chains(), written);
    // The superseded row ages out: the next commit deletes it from the database.
    clock.fetch_add((SUPERSEDED_TTL_MS / 1000) as u64 + 1, Ordering::SeqCst);
    assert!(m.flush_state());
    let third = pizzini_storage::Store::open(&path, &key).unwrap();
    let left = third.load_all().unwrap().issued;
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].state, ChainState::Active);
}
