//! Production check of the bundled channel keys: over real Tor, to each bundled relay, with a throwaway identity.
//!
//! Ignored by default (it needs the Tor network and the production relays). Per relay it (1) dials the onion through the
//! in-process Arti client, (2) runs the post-quantum channel handshake against the bundled pinned key, then (3) runs the real
//! `Client` (channel, HELLO v5 inside it), asks STATUS, and disconnects. No message is sent to anyone: the identity is made
//! on the spot and never leaves this process.
//!
//!   cargo test -p pizzini-client-core --features arti --test production_channel -- --ignored --nocapture

#![cfg(feature = "arti")]

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pizzini_client_core::client::{Client, ClientConfig, Event, LinkState, Timing};
use pizzini_client_core::connector::{ArtiConnector, Connector};
use pizzini_client_core::fleet::{bundled_pq_keys, trusted_relays};
use pizzini_client_core::messenger::StoreSigner;
use pizzini_client_core::wire::Incoming;
use pizzini_crypto_core::{tor, DeviceStore};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the Tor network and the production relays; run on purpose"]
async fn bundled_keys_complete_the_channel_and_hello_v5_on_every_production_relay() {
    let dir = std::env::temp_dir().join(format!("pz-prodchan-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // The SOCKS socket is only bound in a directory closed to everyone else.
    std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    let t0 = Instant::now();
    tor::start(&dir.join("state"), &dir.join("cache"), &dir.join("s")).expect("start tor");
    while !tor::status().ready {
        assert!(t0.elapsed() < Duration::from_secs(240), "Tor did not bootstrap in 240 s: {:?}", tor::status());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    eprintln!("tor bootstrap: {:.2}s", t0.elapsed().as_secs_f32());

    let relays = trusted_relays();
    assert_eq!(relays.len(), 3);
    let mut failures = Vec::new();
    for d in &relays {
        let keys = bundled_pq_keys(&d.host);
        assert_eq!(keys.len(), 1, "{} has one bundled key", d.label);
        eprintln!("== {} {} (key fingerprint {})", d.label, d.host, pizzini_relay_channel::hex(&keys[0].fingerprint()));

        // 1 + 2: Tor dial, then the channel handshake alone.
        let t = Instant::now();
        let dial = ArtiConnector.connect(d).await;
        let dial_t = t.elapsed();
        let stream = match dial {
            Ok(s) => s,
            Err(e) => {
                eprintln!("   dial FAILED after {:.2}s: {e}", dial_t.as_secs_f32());
                failures.push(d.label.clone());
                continue;
            }
        };
        let t = Instant::now();
        let hs = tokio::time::timeout(Duration::from_secs(60), pizzini_relay_channel::stream::connect(stream, &keys[0])).await;
        match hs {
            Ok(Ok(_channel)) => eprintln!("   dial {:.2}s, channel handshake OK {:.2}s", dial_t.as_secs_f32(), t.elapsed().as_secs_f32()),
            Ok(Err(e)) => {
                eprintln!("   channel handshake FAILED after {:.2}s: {e}", t.elapsed().as_secs_f32());
                failures.push(d.label.clone());
                continue;
            }
            Err(_) => {
                eprintln!("   channel handshake TIMED OUT");
                failures.push(d.label.clone());
                continue;
            }
        }

        // 3: the real client against just this relay: channel, HELLO v5, STATUS.
        let store = Arc::new(Mutex::new(DeviceStore::fresh().unwrap()));
        let (id, vk) = {
            let s = store.lock().unwrap();
            (s.identity_public_bytes(), s.delivery_token_verify_key_bytes().unwrap())
        };
        let (client, mut events) = Client::new(ClientConfig {
            peer_id: id,
            verify_key: vk,
            device_id: 1,
            hello_version: 5,
            signer: Arc::new(StoreSigner::new(store.clone())),
            relays: vec![d.clone()],
            connector: Arc::new(ArtiConnector),
            timing: Timing { dial_budget: Duration::from_secs(120), dial_retries: 1, ..Timing::default() },
            event_capacity: 64,
        })
        .expect("client config");
        let t = Instant::now();
        client.connect();
        let (mut connected_at, mut status_at, mut asked) = (None, None, false);
        let deadline = Instant::now() + Duration::from_secs(150);
        while Instant::now() < deadline && status_at.is_none() {
            match tokio::time::timeout(Duration::from_millis(500), events.recv()).await {
                Ok(Some(Event::State { state: LinkState::Connected, .. })) => {
                    if connected_at.is_none() {
                        connected_at = Some(t.elapsed());
                    }
                    asked = true;
                    for l in client.links() {
                        l.request_status().await;
                    }
                }
                Ok(Some(Event::State { state: LinkState::Failed(why), .. })) => {
                    eprintln!("   client FAILED: {why}");
                    break;
                }
                Ok(Some(Event::Frame { frame: Incoming::Status(_), .. })) => status_at = Some(t.elapsed()),
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(_) => {
                    if asked {
                        for l in client.links() {
                            l.request_status().await;
                        }
                    }
                }
            }
        }
        let wire = client.links()[0].wire_version();
        client.disconnect();
        match (connected_at, status_at) {
            (Some(c), Some(s)) => eprintln!(
                "   client: channel + HELLO v5 admitted {:.2}s after connect(), STATUS answered at {:.2}s (wire layout {wire:?})",
                c.as_secs_f32(),
                s.as_secs_f32()
            ),
            _ => {
                eprintln!("   client did NOT get a STATUS answer");
                failures.push(d.label.clone());
            }
        }
    }
    tor::stop();
    assert!(failures.is_empty(), "failed relays: {failures:?}");
}
