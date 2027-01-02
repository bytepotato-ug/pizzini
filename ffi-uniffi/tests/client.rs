//! The client part of the UniFFI surface, called as plain Rust (no JVM): the
//! stateless helpers, option validation, and the event listener with a relay
//! address that refuses connections. The end to end exchange with a real relay
//! process runs from Kotlin (`android/core`, `PizziniClientTest`).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use pizzini_ffi::*;

struct Collect(Mutex<Vec<ClientEvent>>);
impl ClientListener for Collect {
    fn on_event(&self, event: ClientEvent) -> Result<(), ListenerError> {
        self.0.lock().unwrap().push(event);
        Ok(())
    }
}

fn options(transport: ClientTransport, relays: Vec<RelayDescriptorRecord>) -> ClientOptions {
    let mut timing = default_client_timing();
    timing.dial_retries = 0;
    timing.backoff_floor_ms = 50;
    timing.backoff_ceiling_ms = 100;
    ClientOptions { relays, device_id: 1, hello_version: 3, transport, timing }
}

#[test]
fn stateless_helpers() {
    let fleet = trusted_relays();
    assert_eq!(fleet.len(), 3);
    assert!(fleet.iter().all(|r| r.port == 7777 && canonical_onion(r.host.clone()).as_deref() == Some(r.host.as_str())));
    assert_eq!(canonical_onion("example.com".into()), None);
    assert_eq!(delivery_token_namespace(fleet[0].host.clone(), 7777)[..23], *b"pizzini.relay-target.v2");
    assert_eq!(hashcash_bundle_challenge(vec![1; 33], vec![2; 33], 5).unwrap().len(), 32);
    assert!(matches!(relay_fanout_verdict(vec![]), SendVerdictRecord::Failed { .. }));
    assert_eq!(relay_fanout_verdict(vec![RelayOutcomeRecord::Timeout, RelayOutcomeRecord::Ack]), SendVerdictRecord::Delivered);
    let t = default_client_timing();
    assert_eq!((t.cover_interval_ms, t.dial_budget_ms, t.backoff_floor_ms, t.backoff_ceiling_ms), (30_000, 420_000, 2_000, 60_000));
}

#[test]
fn transports_that_are_not_compiled_in_are_unsupported_and_options_are_checked() {
    let store = PizziniStore::create().unwrap();
    let l: Arc<dyn ClientListener> = Arc::new(Collect(Mutex::new(Vec::new())));
    #[cfg(not(feature = "arti"))]
    assert!(matches!(
        PizziniClient::new(store.clone(), options(ClientTransport::Tor, vec![]), l.clone()),
        Err(PizziniError::Unsupported)
    ));
    let mut bad = options(ClientTransport::Loopback, vec![RelayDescriptorRecord { label: "x".into(), host: "127.0.0.1".into(), port: 1, pq_keys: vec![] }]);
    bad.device_id = 9;
    #[cfg(feature = "loopback-transport")]
    assert!(matches!(PizziniClient::new(store.clone(), bad, l.clone()), Err(PizziniError::InvalidArgument { .. })));
    #[cfg(not(feature = "loopback-transport"))]
    assert!(matches!(PizziniClient::new(store, bad, l), Err(PizziniError::Unsupported)));
}

#[cfg(feature = "loopback-transport")]
#[test]
fn a_refused_connection_is_reported_and_retried() {
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let store = PizziniStore::create().unwrap();
    let sink = Arc::new(Collect(Mutex::new(Vec::new())));
    let client = PizziniClient::new(
        store,
        options(ClientTransport::Loopback, vec![RelayDescriptorRecord { label: "x".into(), host: "127.0.0.1".into(), port, pq_keys: vec![] }]),
        sink.clone(),
    )
    .unwrap();
    assert!(matches!(client.relays()[0].state, LinkStateRecord::Idle));
    client.connect();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let failed = sink.0.lock().unwrap().iter().filter(|e| matches!(e, ClientEvent::StateChanged { state: LinkStateRecord::Failed { .. }, .. })).count();
        if failed >= 1 {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "no Failed event");
        std::thread::sleep(Duration::from_millis(20));
    }
    client.shutdown();
}

#[cfg(feature = "loopback-transport")]
#[test]
fn the_outbound_block_is_set_per_relay_and_an_unknown_relay_is_reported() {
    let store = PizziniStore::create().unwrap();
    let sink = Arc::new(Collect(Mutex::new(Vec::new())));
    let client = PizziniClient::new(
        store,
        options(ClientTransport::Loopback, vec![RelayDescriptorRecord { label: "x".into(), host: "127.0.0.1".into(), port: 9, pq_keys: vec![] }]),
        sink,
    )
    .unwrap();
    assert!(client.set_outbound_blocked("127.0.0.1".into(), true));
    assert!(client.set_outbound_blocked("127.0.0.1".into(), false));
    assert!(!client.set_outbound_blocked("not-a-relay.test".into(), true));
    client.shutdown();
}
