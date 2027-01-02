//! Adding a contact from a card: a pasted card never touches the pins of an existing contact, a card scanned in person
//! replaces them, a new contact gets both pins either way (PROTOCOL 4.1 and 11.11). No relay is needed: the client never
//! connects, the bundle request only fails to leave.

use std::io;
use std::sync::{Arc, Mutex};

mod common;

use common::fast_timing;
use pizzini_client_core::client::{Client, ClientConfig};
use pizzini_client_core::connector::{ConnectFuture, Connector};
use pizzini_client_core::fleet::RelayDescriptor;
use pizzini_client_core::messenger::{AddKind, Messenger, MessengerConfig, MessengerError, Persister, StoreSigner};
use pizzini_crypto_core::DeviceStore;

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

fn me() -> (Messenger, Arc<Mutex<DeviceStore>>, Vec<u8>, tokio::sync::mpsc::Receiver<pizzini_client_core::messenger::MessengerEvent>) {
    let store = Arc::new(Mutex::new(DeviceStore::fresh().unwrap()));
    let (id, vk, device) = {
        let s = store.lock().unwrap();
        (s.identity_public_bytes(), s.delivery_token_verify_key_bytes().unwrap(), s.local_device())
    };
    let (client, events) = Client::new(ClientConfig {
        peer_id: id.clone(),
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
    let (m, rx) = Messenger::start(Arc::new(client), events, store.clone(), Arc::new(Snap), cfg).expect("messenger");
    (m, store, id, rx)
}

fn other_identity() -> Vec<u8> {
    DeviceStore::fresh().unwrap().identity_public_bytes()
}

const P1: [u8; 32] = [0x11; 32];
const P2: [u8; 32] = [0x22; 32];
const P3: [u8; 32] = [0x33; 32];
const F3: [u8; 16] = [0x44; 16];

#[tokio::test]
async fn a_pasted_card_for_an_existing_contact_changes_no_pin() {
    let (m, store, _, _ev) = me();
    let b = other_identity();
    let first = m.add_contact_with_card(&b, Some(P1), None, true).await.unwrap();
    assert_eq!(first.kind, AddKind::Added);
    assert_eq!(store.lock().unwrap().pq_fingerprint_of(&b), Some(P1));

    let pasted = m.add_contact_with_card(&b, Some(P2), Some(F3), false).await.unwrap();
    assert_eq!(pasted.kind, AddKind::AlreadyPaired);
    assert!(!pasted.pq_pin_replaced);
    let s = store.lock().unwrap();
    assert_eq!(s.pq_fingerprint_of(&b), Some(P1), "the pasted fingerprint must not replace the pin");
    assert!(s.list_fingerprint(&b).is_none(), "the pasted list fingerprint must not be pinned for an existing contact");
}

#[tokio::test]
async fn a_card_scanned_in_person_replaces_the_pins_and_says_so() {
    let (m, store, _, _ev) = me();
    let b = other_identity();
    m.add_contact_with_card(&b, Some(P1), None, true).await.unwrap();
    let scanned = m.add_contact_with_card(&b, Some(P2), Some(F3), true).await.unwrap();
    assert_eq!(scanned.kind, AddKind::AlreadyPaired);
    assert!(scanned.pq_pin_replaced);
    let s = store.lock().unwrap();
    assert_eq!(s.pq_fingerprint_of(&b), Some(P2));
    assert_eq!(s.list_fingerprint(&b), Some((F3, false)));
    drop(s);
    // The same fingerprint again is no replacement.
    let again = m.add_contact_with_card(&b, Some(P2), None, true).await.unwrap();
    assert!(!again.pq_pin_replaced);
}

#[tokio::test]
async fn a_new_contact_gets_both_pins_from_a_pasted_card() {
    let (m, store, _, _ev) = me();
    let n = other_identity();
    let out = m.add_contact_with_card(&n, Some(P3), Some(F3), false).await.unwrap();
    assert_eq!(out.kind, AddKind::Added);
    assert!(!out.pq_pin_replaced);
    let s = store.lock().unwrap();
    assert_eq!(s.pq_fingerprint_of(&n), Some(P3));
    assert_eq!(s.list_fingerprint(&n), Some((F3, false)));
}

#[tokio::test]
async fn the_own_and_a_blocked_identity_are_still_refused() {
    let (m, _store, own, _ev) = me();
    assert!(matches!(m.add_contact_with_card(&own, Some(P1), None, true).await, Err(MessengerError::BadIdentity)));
    let b = other_identity();
    m.add_contact_with_card(&b, None, None, false).await.unwrap();
    assert!(m.set_blocked(&b, true));
    assert!(matches!(m.add_contact_with_card(&b, Some(P2), None, true).await, Err(MessengerError::Blocked)));
}
