//! A relay refuses a HELLO with a notice and closes. The link state names why, and the link waits long before it tries
//! again. The relay is a stand-in that only sends the notice.

mod common;

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::fast_timing;
use pizzini_client_core::client::{Client, ClientConfig, LinkState, REFUSED_TEXT, REFUSED_V5_TEXT};
use pizzini_client_core::connector::{BoxStream, ConnectFuture, Connector};
use pizzini_client_core::fleet::RelayDescriptor;
use pizzini_client_core::messenger::StoreSigner;
use pizzini_crypto_core::DeviceStore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Reads the HELLO, answers REFUSED (type 14) with `reason` and closes. Counts the connections.
async fn refusing_relay(reason: u8) -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = accepted.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else { return };
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut len = [0u8; 4];
                if s.read_exact(&mut len).await.is_err() {
                    return;
                }
                let mut hello = vec![0u8; u32::from_be_bytes(len) as usize];
                if s.read_exact(&mut hello).await.is_err() {
                    return;
                }
                let _ = s.write_all(&[0, 0, 0, 3, 14, reason, 0]).await;
                let _ = s.shutdown().await;
            });
        }
    });
    (port, accepted)
}

struct MapConnector(HashMap<String, u16>);

impl Connector for MapConnector {
    fn connect<'a>(&'a self, relay: &'a RelayDescriptor) -> ConnectFuture<'a> {
        Box::pin(async move {
            let port = self.0.get(&relay.host).copied().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "unknown test relay"))?;
            let s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
            Ok(Box::new(s) as BoxStream)
        })
    }
}

async fn refused_link_shows(reason: u8, text: &str) {
    let (port, accepted) = refusing_relay(reason).await;
    let store = Arc::new(Mutex::new(DeviceStore::fresh().unwrap()));
    let (id, vk) = {
        let s = store.lock().unwrap();
        (s.identity_public_bytes(), s.delivery_token_verify_key_bytes().unwrap())
    };
    let (client, _events) = Client::new(ClientConfig {
        peer_id: id,
        verify_key: vk,
        device_id: 1,
        hello_version: 3,
        signer: Arc::new(StoreSigner::new(store)),
        relays: vec![RelayDescriptor::new("r.test", "r.test", port)],
        connector: Arc::new(MapConnector(HashMap::from([("r.test".to_string(), port)]))),
        timing: fast_timing(),
        event_capacity: 64,
    })
    .expect("client config");
    client.connect();
    let want = LinkState::Failed(text.to_string());
    let until = Instant::now() + Duration::from_secs(10);
    while client.links()[0].state() != want {
        assert!(Instant::now() < until, "state is {:?}", client.links()[0].state());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Sixty times the ordinary ceiling (24 s here): many ordinary backoffs pass without another attempt.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(accepted.load(Ordering::SeqCst), 1, "the link holds");
    assert_eq!(client.links()[0].state(), want);
}

#[tokio::test]
async fn a_relay_that_requires_the_post_quantum_hello_says_so_and_the_link_holds() {
    refused_link_shows(4, REFUSED_V5_TEXT).await;
}

#[tokio::test]
async fn the_other_reasons_keep_their_text() {
    refused_link_shows(1, REFUSED_TEXT).await;
}
