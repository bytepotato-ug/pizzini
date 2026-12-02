//! How the client reaches a relay.
//!
//! Production: an Arti stream (`ArtiConnector`, feature `arti`). There is no
//! SOCKS5 hop and no Unix socket: the stream comes straight out of the
//! in-process Arti client of `pizzini-crypto-core`, which is why `Socks5.swift`
//! has no Rust twin. Tests and local relays: `LoopbackConnector` (feature
//! `loopback-transport`), plain TCP to `127.0.0.1` only.
//!
//! The rule of `RelayClient.connect` (D1, F-TOR-01) is kept: the only network
//! destinations are canonical v3 onion addresses, plus the loopback test seam
//! which refuses everything but `127.0.0.1`. There is no clearnet fallback.

use std::future::Future;
use std::io;
use std::pin::Pin;

use tokio::io::{AsyncRead, AsyncWrite};

use crate::fleet::RelayDescriptor;

/// Any bidirectional byte stream the relay protocol can run over.
pub trait RelayStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> RelayStream for T {}

pub type BoxStream = Box<dyn RelayStream>;
pub type ConnectFuture<'a> = Pin<Box<dyn Future<Output = io::Result<BoxStream>> + Send + 'a>>;

/// Opens one stream to one relay. Implementations MUST refuse any host that
/// is not allowed by the rule above, with `InvalidInput`.
pub trait Connector: Send + Sync + 'static {
    fn connect<'a>(&'a self, relay: &'a RelayDescriptor) -> ConnectFuture<'a>;
}

/// Plain TCP to `127.0.0.1`, for tests and a relay started on the same
/// machine. The Rust form of `connectLoopbackForTesting`: any other host is
/// refused, so even with this feature compiled in no traffic leaves the device
/// outside Tor.
#[cfg(feature = "loopback-transport")]
#[derive(Debug, Default, Clone, Copy)]
pub struct LoopbackConnector;

#[cfg(feature = "loopback-transport")]
impl Connector for LoopbackConnector {
    fn connect<'a>(&'a self, relay: &'a RelayDescriptor) -> ConnectFuture<'a> {
        Box::pin(async move {
            if relay.host != "127.0.0.1" {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "loopback test seam only connects to 127.0.0.1"));
            }
            let s = tokio::net::TcpStream::connect(("127.0.0.1", relay.port)).await?;
            s.set_nodelay(true)?;
            Ok(Box::new(s) as BoxStream)
        })
    }
}

/// Dial a v3 onion service through the Arti client started with
/// `pizzini_crypto_core::tor::start`. Anything that is not a canonical onion
/// (`fleet::canonical_onion`) is refused before Arti sees it.
#[cfg(feature = "arti")]
#[derive(Debug, Default, Clone, Copy)]
pub struct ArtiConnector;

#[cfg(feature = "arti")]
impl Connector for ArtiConnector {
    fn connect<'a>(&'a self, relay: &'a RelayDescriptor) -> ConnectFuture<'a> {
        Box::pin(async move {
            let Some(host) = crate::fleet::canonical_onion(&relay.host) else {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "This relay isn't a Tor address."));
            };
            let s = pizzini_crypto_core::tor::connect_onion(&host, relay.port).await?;
            Ok(Box::new(s) as BoxStream)
        })
    }
}
