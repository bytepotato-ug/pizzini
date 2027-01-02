//! `add_contact_card` through the UniFFI surface: the `in_person` flag decides whether a card may replace the pins of an
//! existing contact, and the record says what happened.

#![cfg(feature = "loopback-transport")]

use std::sync::Arc;

use pizzini_ffi::*;

struct Quiet;
impl MessengerListener for Quiet {
    fn on_event(&self, _event: MessengerEventRecord) -> Result<(), ListenerError> {
        Ok(())
    }
}
impl StatePersister for Quiet {
    fn save_snapshot(&self, _snapshot: Vec<u8>) -> Result<bool, ListenerError> {
        Ok(true)
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn card(identity: &[u8], pq: u8, list: u8) -> String {
    format!("pizzini1://{}@:7777?l={}&q={}", hex(identity), hex(&[list; 16]), hex(&[pq; 32]))
}

#[test]
fn a_pasted_card_does_not_replace_pins_but_a_scan_does() {
    let mut timing = default_client_timing();
    timing.dial_retries = 0;
    let options = ClientOptions {
        relays: vec![RelayDescriptorRecord { label: "x".into(), host: "127.0.0.1".into(), port: 1, pq_keys: vec![] }],
        device_id: 1,
        hello_version: 3,
        transport: ClientTransport::Loopback,
        timing,
    };
    let own = PizziniStore::create().unwrap();
    let m = PizziniMessenger::new(own, options, Arc::new(Quiet), Arc::new(Quiet)).unwrap();
    let bob = PizziniStore::create().unwrap().identity_public().unwrap();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();

    let first = rt.block_on(m.add_contact_card(card(&bob, 0x11, 0x21), false)).unwrap();
    assert!(!first.already_paired && !first.pq_pin_replaced, "a new contact is added, nothing replaced");

    let pasted = rt.block_on(m.add_contact_card(card(&bob, 0x12, 0x22), false)).unwrap();
    assert!(pasted.already_paired);
    assert!(!pasted.pq_pin_replaced);

    let scanned = rt.block_on(m.add_contact_card(card(&bob, 0x12, 0x22), true)).unwrap();
    assert!(scanned.already_paired);
    assert!(scanned.pq_pin_replaced, "the scan replaced the first pin");

    let again = rt.block_on(m.add_contact_card(card(&bob, 0x12, 0x22), true)).unwrap();
    assert!(!again.pq_pin_replaced);
    m.shutdown();
}
