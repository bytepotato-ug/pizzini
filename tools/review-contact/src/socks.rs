//! Dial a relay's onion address through a local Tor client (SOCKS5, RFC 1928).
//!
//! The same rule as every connector of the client core (F-TOR-01): the only destinations are canonical v3 onion addresses,
//! and the name is handed to Tor unresolved (address type 3), so nothing is looked up outside Tor. There is no clearnet
//! fallback: a proxy that is down means no connection.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use pizzini_client_core::connector::{BoxStream, ConnectFuture, Connector};
use pizzini_client_core::fleet::{canonical_onion, RelayDescriptor};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Tor can take a minute to build a rendezvous circuit; the client's own dial budget cuts in first.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(120);

/// The value of `--socks`.
pub fn socks_address(value: Option<String>) -> Result<SocketAddr, String> {
    let value = value.ok_or("--socks needs an address (host:port)")?;
    value.parse().map_err(|_| format!("--socks: not an IP address and port: {value}"))
}

#[derive(Debug, Clone, Copy)]
pub struct SocksConnector {
    pub proxy: SocketAddr,
}

impl SocksConnector {
    pub fn new(proxy: SocketAddr) -> Self {
        Self { proxy }
    }
}

impl Connector for SocksConnector {
    fn connect<'a>(&'a self, relay: &'a RelayDescriptor) -> ConnectFuture<'a> {
        Box::pin(async move {
            let Some(host) = canonical_onion(&relay.host) else {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "This relay isn't a Tor address."));
            };
            let stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake(self.proxy, &host, relay.port))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tor did not answer the CONNECT in time"))??;
            Ok(Box::new(stream) as BoxStream)
        })
    }
}

async fn handshake(proxy: SocketAddr, host: &str, port: u16) -> io::Result<TcpStream> {
    let mut s = TcpStream::connect(proxy).await?;
    s.set_nodelay(true)?;
    // Greeting: version 5, one method, "no authentication".
    s.write_all(&[5, 1, 0]).await?;
    let mut method = [0u8; 2];
    s.read_exact(&mut method).await?;
    if method != [5, 0] {
        return Err(io::Error::other("the SOCKS proxy wants authentication"));
    }
    let name = host.as_bytes();
    let mut req = vec![5, 1, 0, 3, u8::try_from(name.len()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "host too long"))?];
    req.extend_from_slice(name);
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head).await?;
    if head[0] != 5 {
        return Err(io::Error::other("not a SOCKS5 proxy"));
    }
    if head[1] != 0 {
        return Err(io::Error::new(io::ErrorKind::ConnectionRefused, format!("tor refused the CONNECT (reply {})", head[1])));
    }
    // The bound address is of no use; read it off so the stream starts at the relay's first byte.
    let skip = match head[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await?;
            usize::from(l[0]) + 2
        }
        _ => return Err(io::Error::other("bad SOCKS reply")),
    };
    let mut rest = vec![0u8; skip];
    s.read_exact(&mut rest).await?;
    Ok(s)
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_socks_address_that_cannot_be_read_is_an_error() {
        assert!(super::socks_address(Some("127.0.0.1:9050".into())).is_ok());
        for bad in [None, Some(String::new()), Some("localhost".into()), Some("127.0.0.1".into())] {
            assert!(super::socks_address(bad.clone()).is_err(), "{bad:?}");
        }
    }

    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn refuses_anything_but_an_onion() {
        let c = SocksConnector::new("127.0.0.1:9".parse().unwrap());
        let r = RelayDescriptor::new("x", "example.com", 7777);
        let e = match c.connect(&r).await {
            Ok(_) => panic!("must refuse"),
            Err(e) => e,
        };
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn sends_the_name_unresolved_and_passes_the_stream_on() {
        let onion = "pizzini2rblrswjmq7axintrq55lhnqwudf7vawckrt3toqps26vxxyd.onion";
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut g = [0u8; 3];
            s.read_exact(&mut g).await.unwrap();
            assert_eq!(g, [5, 1, 0]);
            s.write_all(&[5, 0]).await.unwrap();
            let mut h = [0u8; 5];
            s.read_exact(&mut h).await.unwrap();
            assert_eq!(&h[..4], &[5, 1, 0, 3], "CONNECT with a domain name");
            let mut name = vec![0u8; usize::from(h[4])];
            s.read_exact(&mut name).await.unwrap();
            assert_eq!(name, onion.as_bytes());
            let mut p = [0u8; 2];
            s.read_exact(&mut p).await.unwrap();
            assert_eq!(u16::from_be_bytes(p), 7777);
            s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
            s.write_all(b"hi").await.unwrap();
        });
        let c = SocksConnector::new(addr);
        let mut stream = c.connect(&RelayDescriptor::new("x", onion, 7777)).await.unwrap();
        let mut two = [0u8; 2];
        stream.read_exact(&mut two).await.unwrap();
        assert_eq!(&two, b"hi");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn a_refusal_is_an_error() {
        let onion = "pizzini2rblrswjmq7axintrq55lhnqwudf7vawckrt3toqps26vxxyd.onion";
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = [0u8; 3];
            s.read_exact(&mut buf).await.unwrap();
            s.write_all(&[5, 0]).await.unwrap();
            let mut req = vec![0u8; 5 + onion.len() + 2];
            s.read_exact(&mut req).await.unwrap();
            s.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        });
        let c = SocksConnector::new(addr);
        assert!(c.connect(&RelayDescriptor::new("x", onion, 7777)).await.is_err());
    }
}
