//! A panic in one event drops that event and says so, and a relay link that keeps panicking is retried with growing
//! pauses and then left down. Tests are built with unwinding.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pizzini_client_core::client::{Client, ClientConfig, Event, LinkState, Timing, MAX_LINK_PANICS, STOPPED_TEXT};
use pizzini_client_core::connector::{ConnectFuture, Connector};
use pizzini_client_core::fleet::RelayDescriptor;
use pizzini_client_core::messenger::{Clock, Messenger, MessengerConfig, MessengerEvent, Persister, StoreSigner};
use pizzini_client_core::wire::Incoming;
use pizzini_crypto_core::DeviceStore;
use tokio::sync::mpsc;

/// Every dial panics.
struct Panics(Arc<AtomicUsize>);

impl Connector for Panics {
    fn connect<'a>(&'a self, _relay: &'a RelayDescriptor) -> ConnectFuture<'a> {
        self.0.fetch_add(1, Ordering::SeqCst);
        panic!("test panic in a dial")
    }
}

struct Save;

impl Persister for Save {
    fn persist(&self, _: &[u8]) -> bool {
        true
    }
}

fn timing() -> Timing {
    Timing {
        cover_interval: Duration::from_millis(300),
        dial_budget: Duration::from_secs(20),
        dial_retries: 0,
        dial_retry_delay: Duration::from_millis(50),
        backoff_floor: Duration::from_millis(20),
        backoff_ceiling: Duration::from_millis(100),
        send_timeout: Duration::from_secs(10),
    }
}

fn client(dials: Arc<AtomicUsize>) -> (Arc<Client>, mpsc::Receiver<Event>, Arc<Mutex<DeviceStore>>) {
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
        relays: vec![RelayDescriptor::new("r.test", "r.test", 1)],
        connector: Arc::new(Panics(dials)),
        timing: timing(),
        event_capacity: 64,
    })
    .expect("client config");
    (Arc::new(client), events, store)
}

async fn next(out: &mut mpsc::Receiver<MessengerEvent>) -> MessengerEvent {
    tokio::time::timeout(Duration::from_secs(5), out.recv()).await.expect("an event").expect("open")
}

#[tokio::test]
async fn a_link_that_keeps_panicking_is_stopped() {
    let dials = Arc::new(AtomicUsize::new(0));
    let (client, _events, _) = client(dials.clone());
    client.connect();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(dials.load(Ordering::SeqCst), MAX_LINK_PANICS, "no more attempts after the last one");
    assert_eq!(client.links()[0].state(), LinkState::Failed(STOPPED_TEXT.into()));
}

#[tokio::test]
async fn a_panic_drops_one_event_and_the_next_is_still_handled() {
    let (client, _unused, store) = client(Arc::default());
    let (tx, events_in) = mpsc::channel(8);
    let explode = Arc::new(AtomicBool::new(false));
    let flag = explode.clone();
    let clock: Clock = Arc::new(move || {
        assert!(!flag.load(Ordering::SeqCst), "test panic in the clock");
        1_800_000_000.0
    });
    let cfg = MessengerConfig { clock, tick_interval: None, ..MessengerConfig::default() };
    let (_m, mut out) = Messenger::start(client, events_in, store, Arc::new(Save), cfg).expect("messenger");

    explode.store(true, Ordering::SeqCst);
    tx.send(Event::State { relay: "r.test".into(), state: LinkState::Connected }).await.unwrap();
    loop {
        if let MessengerEvent::InternalError { poisoned } = next(&mut out).await {
            assert!(!poisoned);
            break;
        }
    }
    explode.store(false, Ordering::SeqCst);
    tx.send(Event::Frame { relay: "r.test".into(), frame: Incoming::Refused { reason: 1, days: 2 } }).await.unwrap();
    loop {
        if matches!(next(&mut out).await, MessengerEvent::RelayPqRefused { reason: 1, days: 2, .. }) {
            break;
        }
    }
}
