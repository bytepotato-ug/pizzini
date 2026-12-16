//! Phone to phone transfer (`TransferChannel.swift`, `TransferSession.swift`, `TransferFlows.swift`, PROTOCOL 21.3 and 21.5).
//!
//! | Module | What it holds |
//! |---|---|
//! | [`noise`] | `Noise_NKpsk0_25519_ChaChaPoly_SHA256`, written on the primitives of the crate like the Swift code on CryptoKit |
//! | [`frame`] | the transport frames (`BEGIN`, `CHUNK`, `END`, `READY`, `CONFIRMED`, `REJECTED`, `ABORT`) |
//! | [`qr`] | the QR payload `pizzini-transfer:1:...` (and version 2 for linking) |
//! | [`channel`] | the secure channel over a [`Transport`], with the six digit check number |
//! | [`source`] | the label of a peer's address, the key of the per source failure count |
//! | [`session`] | the byte protocol: [`session::send`] (old phone), [`session::receive`] (new phone), late confirmation |
//! | [`flows`] | both state machines with the platform behind small traits, the offline rules of PROTOCOL 21.3 |
//!
//! The platform provides the byte stream ([`Transport`]: a socket found through Bonjour or NSD) and the user interface; this
//! code never opens a socket.

pub mod channel;
pub mod flows;
pub mod frame;
pub mod noise;
pub mod qr;
pub mod session;
pub mod source;

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use tokio::sync::mpsc;

pub use channel::SecureChannel;
pub use flows::{
    FailedAttemptCounter, NewPhase, NewPhoneFlow, NewPhonePlatform, OldPhase, OldPhoneFlow, OldPhonePlatform, TransferFailure,
    TransferTiming,
};
pub use frame::TransferFrame;
pub use qr::TransferQrPayload;
pub use session::{RejectReason, SendHooks};

use super::error::TransferError;

/// A boxed future, the shape of an async method of a trait object.
pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The byte stream under the channel (`TransferTransport`): a TCP connection found through Bonjour or NSD on the platform, an
/// in memory pipe in the tests. Methods take `&self`: one task sends while another receives.
pub trait Transport: Send + Sync {
    fn send<'a>(&'a self, data: &'a [u8]) -> BoxFut<'a, Result<(), TransferError>>;
    /// Exactly `count` bytes, or [`TransferError::ConnectionClosed`] when the connection ends first.
    fn receive_exact<'a>(&'a self, count: usize) -> BoxFut<'a, Result<Vec<u8>, TransferError>>;
    /// Close the connection. A pending `receive_exact` fails. Safe to call repeatedly.
    fn close(&self);
    /// Where the peer comes from, as [`source::source_label`] spells it (IPv4 whole, IPv6 the first 64 bits), `None` when the
    /// platform cannot tell. The new phone counts failed handshakes per label.
    fn remote_label(&self) -> Option<String> {
        None
    }
}

/// One end of an in memory byte pipe ([`memory_pair`]).
pub struct MemoryTransport {
    tx: Mutex<Option<mpsc::UnboundedSender<Vec<u8>>>>,
    rx: tokio::sync::Mutex<MemoryRx>,
    closed_tx: tokio::sync::watch::Sender<bool>,
    closed_rx: tokio::sync::watch::Receiver<bool>,
}

struct MemoryRx {
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
    pending: Vec<u8>,
}

/// Two connected in memory transports: what one sends the other receives, in order.
pub fn memory_pair() -> (Arc<MemoryTransport>, Arc<MemoryTransport>) {
    let (a_tx, a_rx) = mpsc::unbounded_channel();
    let (b_tx, b_rx) = mpsc::unbounded_channel();
    let make = |tx, rx| {
        let (closed_tx, closed_rx) = tokio::sync::watch::channel(false);
        Arc::new(MemoryTransport {
            tx: Mutex::new(Some(tx)),
            rx: tokio::sync::Mutex::new(MemoryRx { rx, pending: Vec::new() }),
            closed_tx,
            closed_rx,
        })
    };
    (make(a_tx, b_rx), make(b_tx, a_rx))
}

impl Transport for MemoryTransport {
    fn send<'a>(&'a self, data: &'a [u8]) -> BoxFut<'a, Result<(), TransferError>> {
        Box::pin(async move {
            let guard = self.tx.lock().unwrap_or_else(|e| e.into_inner());
            match guard.as_ref() {
                Some(tx) => tx.send(data.to_vec()).map_err(|_| TransferError::ConnectionClosed),
                None => Err(TransferError::ConnectionClosed),
            }
        })
    }

    fn receive_exact<'a>(&'a self, count: usize) -> BoxFut<'a, Result<Vec<u8>, TransferError>> {
        Box::pin(async move {
            let mut st = self.rx.lock().await;
            let mut closed = self.closed_rx.clone();
            while st.pending.len() < count {
                if *closed.borrow() {
                    return Err(TransferError::ConnectionClosed);
                }
                tokio::select! {
                    got = st.rx.recv() => match got {
                        Some(bytes) => st.pending.extend_from_slice(&bytes),
                        None => return Err(TransferError::ConnectionClosed),
                    },
                    _ = closed.changed() => {}
                }
            }
            let rest = st.pending.split_off(count);
            Ok(std::mem::replace(&mut st.pending, rest))
        })
    }

    fn close(&self) {
        // Dropping the sender ends the peer's receive once it drained what was sent; the flag wakes our own receive.
        self.tx.lock().unwrap_or_else(|e| e.into_inner()).take();
        let _ = self.closed_tx.send(true);
    }
}
