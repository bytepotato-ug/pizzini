//! A save that fails is told to the host once, retried by the maintenance walk, and told again when it works.
//! Nothing here needs a relay: `discard_held_session_replacement` saves the ratchet and the state like a received frame does.

mod common;

use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::fast_timing;
use pizzini_client_core::client::{Client, ClientConfig};
use pizzini_client_core::connector::{ConnectFuture, Connector};
use pizzini_client_core::fleet::RelayDescriptor;
use pizzini_client_core::messenger::{Clock, Messenger, MessengerConfig, MessengerEvent, Persister, StoreSigner};
use pizzini_client_core::state::{StateSink, StateView};
use pizzini_crypto_core::DeviceStore;
use tokio::sync::mpsc;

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

/// A store that can be made to refuse, and counts what it was asked.
struct Flaky {
    healthy: AtomicBool,
    attempts: AtomicU64,
    saved_snapshots: AtomicU64,
}

impl StateSink for Flaky {
    fn commit(&self, snapshot: Option<&[u8]>, _view: &StateView) -> bool {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        let ok = self.healthy.load(Ordering::SeqCst);
        if ok && snapshot.is_some() {
            self.saved_snapshots.fetch_add(1, Ordering::SeqCst);
        }
        ok
    }
}

fn start(capacity: usize) -> (Messenger, mpsc::Receiver<MessengerEvent>, Arc<AtomicU64>, Arc<Flaky>) {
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
    let cfg = MessengerConfig {
        clock: clk,
        tick_interval: None,
        decoy_delay: (Duration::from_secs(60), Duration::from_secs(61)),
        event_capacity: capacity,
        ..MessengerConfig::default()
    };
    let (m, rx) = Messenger::start(Arc::new(client), events, store, Arc::new(Snap), cfg).expect("messenger");
    let sink = Arc::new(Flaky { healthy: AtomicBool::new(true), attempts: AtomicU64::new(0), saved_snapshots: AtomicU64::new(0) });
    m.set_sink(sink.clone());
    (m, rx, clock, sink)
}

/// Every `StorageHealth` event waiting in the queue, in order.
fn health(rx: &mut mpsc::Receiver<MessengerEvent>) -> Vec<bool> {
    let mut out = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        if let MessengerEvent::StorageHealth { failing } = ev {
            out.push(failing);
        }
    }
    out
}

fn peer() -> Vec<u8> {
    let mut v = vec![0x05];
    v.extend_from_slice(&[7u8; 32]);
    v
}

#[tokio::test]
async fn a_failed_save_is_told_once_retried_by_the_walk_and_told_again_when_it_works() {
    let (m, mut rx, clock, sink) = start(64);
    assert!(!m.storage_failing());

    sink.healthy.store(false, Ordering::SeqCst);
    m.discard_held_session_replacement(&peer(), 1);
    assert!(m.storage_failing());
    assert_eq!(health(&mut rx), vec![true], "one event for the change to failing");

    // Another failure is no news.
    m.discard_held_session_replacement(&peer(), 1);
    assert!(health(&mut rx).is_empty(), "the same state is not repeated");

    // The walk retries at most every few seconds, and a retry that fails stays quiet.
    clock.fetch_add(6, Ordering::SeqCst);
    let before = sink.attempts.load(Ordering::SeqCst);
    m.tick().await;
    assert_eq!(sink.attempts.load(Ordering::SeqCst), before + 1, "the walk tried the save again");
    m.tick().await;
    assert_eq!(sink.attempts.load(Ordering::SeqCst), before + 1, "but not twice within the retry gap");
    assert!(health(&mut rx).is_empty());

    // The store works again: the next walk saves, with the ratchet snapshot, and the way back is announced once.
    sink.healthy.store(true, Ordering::SeqCst);
    clock.fetch_add(6, Ordering::SeqCst);
    m.tick().await;
    assert!(!m.storage_failing());
    assert_eq!(sink.saved_snapshots.load(Ordering::SeqCst), 1);
    assert_eq!(health(&mut rx), vec![false], "one event for the change back to healthy");
    m.tick().await;
    assert!(health(&mut rx).is_empty());
}

#[tokio::test]
async fn a_good_save_after_a_failure_reports_healthy_without_waiting_for_the_walk() {
    let (m, mut rx, _clock, sink) = start(64);
    sink.healthy.store(false, Ordering::SeqCst);
    assert!(!m.flush_state());
    assert!(m.storage_failing());
    sink.healthy.store(true, Ordering::SeqCst);
    assert!(m.flush_state());
    assert!(!m.storage_failing());
    assert_eq!(health(&mut rx), vec![true, false]);
}

#[tokio::test]
async fn a_full_event_queue_delays_the_news_and_never_loses_it_or_panics() {
    // One slot, taken by the first failure; the way back cannot be queued until the host reads.
    let (m, mut rx, _clock, sink) = start(1);
    sink.healthy.store(false, Ordering::SeqCst);
    assert!(!m.flush_state());
    sink.healthy.store(true, Ordering::SeqCst);
    assert!(m.flush_state(), "a full queue does not make a good save fail");
    assert!(!m.storage_failing());
    assert_eq!(health(&mut rx), vec![true]);
    // The queue has room again: the walk tells what the host has not heard.
    m.tick().await;
    assert_eq!(health(&mut rx), vec![false]);
}
