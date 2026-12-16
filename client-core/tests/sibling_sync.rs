//! What a sibling device may change through `accountSync` (PROTOCOL 11.9): the verified and muted marks of a contact are
//! never taken over, a contact it adds is announced in its chat, a block of a stranger is kept across a restart and holds
//! when the stranger's card is added, and the "last seen" mark never moves past now. No relay is needed: the client never
//! connects.

use std::io;
use std::sync::{Arc, Mutex};

mod common;

use common::fast_timing;
use pizzini_client_core::actions::RowKind;
use pizzini_client_core::client::{Client, ClientConfig};
use pizzini_client_core::connector::{ConnectFuture, Connector};
use pizzini_client_core::devices::sync;
use pizzini_client_core::envelope::{AccountChange, AccountSync, ContactState};
use pizzini_client_core::fleet::RelayDescriptor;
use pizzini_client_core::messenger::{Messenger, MessengerConfig, MessengerError, Persister, ReadReceiptsMode, StoreSigner};
use pizzini_crypto_core::DeviceStore;
use pizzini_storage::Store;

struct Refuse;

impl Connector for Refuse {
    fn connect<'a>(&'a self, _relay: &'a RelayDescriptor) -> ConnectFuture<'a> {
        Box::pin(async { Err(io::Error::new(io::ErrorKind::ConnectionRefused, "no relay in this test")) })
    }
}

struct Snap;

impl Persister for Snap {
    fn persist(&self, snapshot: &[u8]) -> bool {
        assert!(!snapshot.is_empty());
        true
    }
}

fn me() -> (Messenger, tokio::sync::mpsc::Receiver<pizzini_client_core::messenger::MessengerEvent>) {
    let store = Arc::new(Mutex::new(DeviceStore::fresh().unwrap()));
    let (id, vk, device) = {
        let s = store.lock().unwrap();
        (s.identity_public_bytes(), s.delivery_token_verify_key_bytes().unwrap(), s.local_device())
    };
    let (client, events) = Client::new(ClientConfig {
        peer_id: id,
        verify_key: vk,
        device_id: device,
        hello_version: 3,
        signer: Arc::new(StoreSigner::new(store.clone())),
        relays: vec![RelayDescriptor::new("r.test", "r.test", 7777)],
        connector: Arc::new(Refuse),
        timing: fast_timing(),
        event_capacity: 64,
    })
    .expect("client config");
    let cfg = MessengerConfig { tick_interval: None, ..MessengerConfig::default() };
    Messenger::start(Arc::new(client), events, store, Arc::new(Snap), cfg).expect("messenger")
}

fn other_identity() -> Vec<u8> {
    DeviceStore::fresh().unwrap().identity_public_bytes()
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64
}

fn added(identity: &[u8], name: &str) -> AccountSync {
    AccountSync {
        stamp_millis: now_ms(),
        change: AccountChange::ContactAdded { identity: identity.to_vec(), source: 1, added_at_millis: now_ms(), name: name.into(), device_list: Vec::new() },
    }
}

fn block(identity: &[u8], blocked: bool, stamp: u64) -> AccountSync {
    AccountSync { stamp_millis: stamp, change: AccountChange::BlockChanged { identity: identity.to_vec(), blocked } }
}

/// S1: the marks that only make sense on the device that checked them are not taken over, and a huge value is harmless.
#[tokio::test]
async fn a_contact_change_takes_over_name_timer_and_mode_but_never_the_marks() {
    let (m, _ev) = me();
    let b = other_identity();
    m.apply_account_sync_for_test(added(&b, "Bea")).await;
    assert!(m.contact(&b).is_some());
    let change = ContactState { identity: b.clone(), verified_at_millis: u64::MAX, muted_at_millis: u64::MAX, ttl_seconds: 3600, receipts_mode: 2, name: " Beatrice ".into() };
    m.apply_account_sync_for_test(AccountSync { stamp_millis: now_ms() + 1000, change: AccountChange::ContactChanged(change) }).await;
    let c = m.contact(&b).unwrap();
    assert_eq!(c.display_name, "Beatrice");
    assert_eq!(c.ttl_seconds, 3600);
    assert_eq!(c.read_receipts, ReadReceiptsMode::AlwaysOff);
    assert!(!c.blocked && !c.session_established, "nothing else moved");
}

/// S5: a contact a sibling adds gets one system row that says where it came from.
#[tokio::test]
async fn a_contact_added_by_a_sibling_announces_its_origin_in_the_chat() {
    let (m, _ev) = me();
    let b = other_identity();
    m.apply_account_sync_for_test(added(&b, "Bea")).await;
    assert_eq!(m.contact(&b).unwrap().display_name, "Bea");
    let rows = m.rows(&b);
    let system: Vec<_> = rows.iter().filter(|r| r.kind == RowKind::System).collect();
    assert_eq!(system.len(), 1);
    assert_eq!(system[0].text, "Added from your other device. Not verified here.");
    // The same change again is a duplicate: no second row.
    m.apply_account_sync_for_test(added(&b, "Bea")).await;
    assert_eq!(m.rows(&b).iter().filter(|r| r.kind == RowKind::System).count(), 1);
}

/// S3: a stranger blocked on the other device cannot be added here from a card, and a sibling cannot add it either; the
/// block ends when the sibling lifts it.
#[tokio::test]
async fn the_block_of_a_stranger_stops_a_card_and_a_sibling_add_until_it_is_lifted() {
    let (m, _ev) = me();
    let x = other_identity();
    m.apply_account_sync_for_test(block(&x, true, now_ms())).await;
    assert!(matches!(m.add_contact_with_card(&x, None, None, true).await, Err(MessengerError::Blocked)));
    m.apply_account_sync_for_test(added(&x, "X")).await;
    assert!(m.contact(&x).is_none(), "a blocked identity is not added by a sibling either");
    m.apply_account_sync_for_test(block(&x, false, now_ms() + 10)).await;
    assert!(m.add_contact_with_card(&x, None, None, true).await.is_ok());
}

/// S2: the blocks of strangers are written to the store with the device state and come back after a restart, and a stranger
/// whose block was lifted is gone from the store.
#[tokio::test]
async fn blocked_strangers_survive_a_restart_of_the_store() {
    const KEY: [u8; 32] = [9u8; 32];
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("s.db");
    let (x, y) = (other_identity(), other_identity());
    {
        let (m, _ev) = me();
        let store = Arc::new(Store::open(&path, &KEY).unwrap());
        store.load_all().unwrap();
        m.set_sink(store.clone());
        m.apply_account_sync_for_test(block(&x, true, now_ms())).await;
        m.apply_account_sync_for_test(block(&y, true, now_ms() + 1)).await;
        m.apply_account_sync_for_test(block(&y, false, now_ms() + 2)).await;
        assert!(m.flush_state());
    }
    let store = Arc::new(Store::open(&path, &KEY).unwrap());
    let loaded = store.load_all().unwrap();
    assert_eq!(loaded.devices.blocked_unknown, vec![x.clone()], "only the stranger that is still blocked is kept");
    let (fresh, _ev) = me();
    loaded.apply_to(&fresh).unwrap();
    assert!(matches!(fresh.add_contact_with_card(&x, None, None, true).await, Err(MessengerError::Blocked)));
    assert!(fresh.add_contact_with_card(&y, None, None, true).await.is_ok());
}

/// S4 (V5): "last seen" never moves past now, with or without a mark held.
#[test]
fn last_seen_after_a_clear_never_passes_now() {
    let table: [(Option<f64>, f64, f64, f64); 5] =
        [(None, 100.0, 50.0, 50.0), (Some(10.0), 100.0, 50.0, 50.0), (Some(60.0), 100.0, 50.0, 60.0), (None, 40.0, 50.0, 40.0), (Some(45.0), 40.0, 50.0, 45.0)];
    for (held, cutoff, now, want) in table {
        assert_eq!(sync::last_seen_after_clear(held, cutoff, now), want, "held {held:?} cutoff {cutoff} now {now}");
    }
}

/// The same rule through the handler: a clear stamped a few minutes ahead leaves no mark in the future.
#[tokio::test]
async fn a_clear_stamped_ahead_leaves_no_mark_in_the_future() {
    let (m, _ev) = me();
    let b = other_identity();
    m.apply_account_sync_for_test(added(&b, "Bea")).await;
    let before = now_ms() as f64 / 1000.0;
    m.apply_account_sync_for_test(AccountSync { stamp_millis: now_ms() + 4 * 60_000, change: AccountChange::ChatCleared { scope: b.clone() } }).await;
    let mark = m.last_seen(&b).expect("the clear sets a mark");
    assert!(mark <= now_ms() as f64 / 1000.0 + 0.5 && mark >= before - 0.5, "mark {mark}");
}

/// S4 (V6): the limit counts blocked contacts and blocked strangers together.
#[test]
fn the_block_limit_counts_every_blocked_identity() {
    let (x, own) = ([2u8; 33], [1u8; 33]);
    assert!(sync::block_change_allowed(&x, &own, false, false, 99));
    assert!(!sync::block_change_allowed(&x, &own, false, false, 100));
    // 60 blocked contacts and 39 strangers make 99, 60 and 40 make 100.
    assert!(sync::block_change_allowed(&x, &own, false, false, 60 + 39));
    assert!(!sync::block_change_allowed(&x, &own, false, false, 60 + 40));
}

/// The limit holds through the handler: contacts blocked here count against the strangers a sibling may block.
#[tokio::test]
async fn blocked_contacts_use_up_the_budget_for_blocked_strangers() {
    let (m, _ev) = me();
    for i in 0..60 {
        let c = other_identity();
        m.restore_contact(&c).unwrap();
        m.set_blocked(&c, true);
        assert!(m.contact(&c).unwrap().blocked, "contact {i}");
    }
    let mut strangers = Vec::new();
    for _ in 0..45 {
        strangers.push(other_identity());
    }
    for (i, s) in strangers.iter().enumerate() {
        m.apply_account_sync_for_test(block(s, true, now_ms() + i as u64)).await;
    }
    let blocked_strangers = {
        let mut n = 0;
        for s in &strangers {
            if matches!(m.add_contact_with_card(s, None, None, true).await, Err(MessengerError::Blocked)) {
                n += 1;
            }
        }
        n
    };
    assert_eq!(blocked_strangers, 40, "60 blocked contacts leave room for 40 strangers");
}
