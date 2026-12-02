//! Minimal SOCKS5 server (RFC 1928) for the in-process Tor client.
//!
//! Scope, deliberately narrow:
//!
//! * method: "no authentication" only (the listener is a Unix domain
//!   socket with mode 0600 inside the app container, so the file system
//!   already is the access control);
//! * command: CONNECT only;
//! * address type: domain name only. Pizzini is onion only, so IPv4 and
//!   IPv6 targets are refused with 0x08 and no name is ever resolved
//!   locally;
//! * target policy: a version 3 onion address (`<56 base32>.onion`),
//!   anything else is refused with 0x02 (connection not allowed by
//!   ruleset) before any network activity.
//!
//! The protocol half (`negotiate`, `Reply`) is generic over tokio I/O
//! and has no dependency on Arti, so it is tested with in-memory streams.
//! `serve` takes an [`Upstream`] so the whole server can be tested over
//! a real Unix socket without a network.

use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;

pub(crate) const SOCKS_VERSION: u8 = 5;
const METHOD_NO_AUTH: u8 = 0x00;
const METHOD_NONE_ACCEPTABLE: u8 = 0xFF;
const CMD_CONNECT: u8 = 0x01;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
#[cfg(test)]
const ATYP_IPV6: u8 = 0x04;

/// Time a local client gets to finish the SOCKS handshake. The client is
/// our own app on a Unix socket, so this only bounds a stuck peer.
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Most simultaneous SOCKS connections. Pizzini opens a handful (one per
/// relay plus transparency-log fetches); the cap bounds a runaway loop.
pub(crate) const MAX_CONNECTIONS: usize = 64;

/// SOCKS5 reply codes (RFC 1928, section 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Reply {
    Succeeded = 0x00,
    GeneralFailure = 0x01,
    NotAllowed = 0x02,
    NetworkUnreachable = 0x03,
    HostUnreachable = 0x04,
    ConnectionRefused = 0x05,
    TtlExpired = 0x06,
    CommandNotSupported = 0x07,
    AddressTypeNotSupported = 0x08,
}

/// A validated CONNECT target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    /// Lower-case `<56 base32 chars>.onion`.
    pub host: String,
    pub port: u16,
}

/// Why `negotiate` ended without a target. The matching SOCKS reply has
/// already been written (where the protocol allows one).
#[derive(Debug)]
pub enum Rejected {
    /// Local I/O failed or the peer vanished.
    Io(io::Error),
    /// The peer spoke something that is not SOCKS5 CONNECT to an onion.
    Protocol(Reply),
}

impl From<io::Error> for Rejected {
    fn from(e: io::Error) -> Self {
        Rejected::Io(e)
    }
}

/// True for `<56 chars of a-z2-7>.onion` (case-insensitive).
pub fn is_v3_onion(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    let Some(label) = lower.strip_suffix(".onion") else {
        return false;
    };
    label.len() == 56
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
}

/// The 10-byte reply: version, code, reserved, IPv4 0.0.0.0, port 0.
/// The bound address is meaningless for an onion stream; clients still
/// expect a well-formed one.
pub fn encode_reply(code: Reply) -> [u8; 10] {
    [SOCKS_VERSION, code as u8, 0, ATYP_IPV4, 0, 0, 0, 0, 0, 0]
}

pub async fn send_reply<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    code: Reply,
) -> io::Result<()> {
    w.write_all(&encode_reply(code)).await?;
    w.flush().await
}

/// Runs the SOCKS5 greeting and the CONNECT request. On success the
/// caller must answer with `send_reply` once the upstream connect
/// finished. On `Rejected::Protocol` the failure reply (or the method
/// refusal) has already been sent.
pub async fn negotiate<S>(s: &mut S) -> Result<Target, Rejected>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    // Greeting: VER NMETHODS METHODS...
    let mut head = [0u8; 2];
    s.read_exact(&mut head).await?;
    if head[0] != SOCKS_VERSION {
        return Err(Rejected::Protocol(Reply::GeneralFailure));
    }
    let n = usize::from(head[1]);
    let mut methods = vec![0u8; n];
    s.read_exact(&mut methods).await?;
    if !methods.contains(&METHOD_NO_AUTH) {
        s.write_all(&[SOCKS_VERSION, METHOD_NONE_ACCEPTABLE]).await?;
        s.flush().await?;
        return Err(Rejected::Protocol(Reply::GeneralFailure));
    }
    s.write_all(&[SOCKS_VERSION, METHOD_NO_AUTH]).await?;
    s.flush().await?;

    // Request: VER CMD RSV ATYP DST.ADDR DST.PORT
    let mut req = [0u8; 4];
    s.read_exact(&mut req).await?;
    if req[0] != SOCKS_VERSION || req[2] != 0 {
        send_reply(s, Reply::GeneralFailure).await?;
        return Err(Rejected::Protocol(Reply::GeneralFailure));
    }
    if req[1] != CMD_CONNECT {
        send_reply(s, Reply::CommandNotSupported).await?;
        return Err(Rejected::Protocol(Reply::CommandNotSupported));
    }
    if req[3] != ATYP_DOMAIN {
        // IPv4, IPv6 and unknown types alike: onion only, so never
        // connect to, or resolve, a literal address.
        send_reply(s, Reply::AddressTypeNotSupported).await?;
        return Err(Rejected::Protocol(Reply::AddressTypeNotSupported));
    }
    let mut len = [0u8; 1];
    s.read_exact(&mut len).await?;
    let mut name = vec![0u8; usize::from(len[0])];
    s.read_exact(&mut name).await?;
    let mut port = [0u8; 2];
    s.read_exact(&mut port).await?;
    let port = u16::from_be_bytes(port);

    let host = match String::from_utf8(name) {
        Ok(h) if is_v3_onion(&h) => h.to_ascii_lowercase(),
        _ => {
            send_reply(s, Reply::NotAllowed).await?;
            return Err(Rejected::Protocol(Reply::NotAllowed));
        }
    };
    if port == 0 {
        send_reply(s, Reply::GeneralFailure).await?;
        return Err(Rejected::Protocol(Reply::GeneralFailure));
    }
    Ok(Target { host, port })
}

/// Where accepted CONNECTs go. Implemented by the Arti client and by
/// test doubles.
pub trait Upstream: Send + Sync + 'static {
    type Stream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static;
    fn connect(&self, target: &Target) -> impl Future<Output = Result<Self::Stream, Reply>> + Send;
}

/// Resolves once the local peer has closed (or misused) its side while
/// we still wait for the upstream connect: SOCKS5 clients send nothing
/// before our reply, so any byte or EOF means they are gone or broken.
async fn peer_gone(sock: &UnixStream) {
    loop {
        if sock.readable().await.is_err() {
            return;
        }
        let mut b = [0u8; 1];
        match sock.try_read(&mut b) {
            Ok(_) => return,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(_) => return,
        }
    }
}

async fn handle<U: Upstream>(mut sock: UnixStream, up: Arc<U>) {
    let target = match tokio::time::timeout(HANDSHAKE_TIMEOUT, negotiate(&mut sock)).await {
        Ok(Ok(t)) => t,
        _ => return,
    };
    let connected = tokio::select! {
        r = up.connect(&target) => r,
        () = peer_gone(&sock) => return,
    };
    let mut upstream = match connected {
        Ok(s) => s,
        Err(code) => {
            let _ = send_reply(&mut sock, code).await;
            return;
        }
    };
    if send_reply(&mut sock, Reply::Succeeded).await.is_err() {
        return;
    }
    let _ = tokio::io::copy_bidirectional(&mut sock, &mut upstream).await;
}

/// Accept loop. Returns only if the task is dropped or aborted.
pub async fn serve<U: Upstream>(listener: UnixListener, up: Arc<U>) {
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let Ok((mut sock, _)) = listener.accept().await else {
            // Transient accept errors (EMFILE and similar) must not spin.
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            // Over the cap: refuse politely and move on.
            tokio::spawn(async move {
                let _ = send_reply(&mut sock, Reply::GeneralFailure).await;
            });
            continue;
        };
        let up = up.clone();
        tokio::spawn(async move {
            handle(sock, up).await;
            drop(permit);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    const ONION: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";

    fn request(cmd: u8, rsv: u8, atyp: u8, addr: &[u8], port: u16) -> Vec<u8> {
        let mut v = vec![SOCKS_VERSION, cmd, rsv, atyp];
        v.extend_from_slice(addr);
        v.extend_from_slice(&port.to_be_bytes());
        v
    }

    fn domain(name: &str) -> Vec<u8> {
        let mut v = vec![name.len() as u8];
        v.extend_from_slice(name.as_bytes());
        v
    }

    /// Drives `negotiate` with `client_bytes`, returns (result, bytes the
    /// server wrote back).
    async fn run(client_bytes: Vec<u8>) -> (Result<Target, Rejected>, Vec<u8>) {
        let (mut client, mut server) = duplex(4096);
        client.write_all(&client_bytes).await.unwrap();
        client.shutdown().await.unwrap();
        let res = negotiate(&mut server).await;
        drop(server);
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        (res, out)
    }

    fn full(req: Vec<u8>) -> Vec<u8> {
        let mut v = vec![5, 1, 0];
        v.extend(req);
        v
    }

    #[test]
    fn onion_shape() {
        assert!(is_v3_onion(ONION));
        assert!(is_v3_onion(&ONION.to_uppercase()));
        assert!(!is_v3_onion("example.com"));
        assert!(!is_v3_onion("evil.com.onion"));
        assert!(!is_v3_onion(&format!("{}.onion", "a".repeat(55))));
        assert!(!is_v3_onion(&format!("{}.onion", "a".repeat(57))));
        assert!(!is_v3_onion(&format!("{}.onion", "1".repeat(56))));
        assert!(!is_v3_onion(&format!("{}.onion", "a".repeat(16))));
        assert!(!is_v3_onion(""));
    }

    #[test]
    fn reply_framing() {
        assert_eq!(encode_reply(Reply::Succeeded), [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(encode_reply(Reply::HostUnreachable)[1], 4);
        assert_eq!(encode_reply(Reply::NotAllowed)[1], 2);
        assert_eq!(encode_reply(Reply::ConnectionRefused)[1], 5);
        assert_eq!(encode_reply(Reply::TtlExpired)[1], 6);
    }

    #[tokio::test]
    async fn accepts_onion_connect() {
        let (res, out) = run(full(request(1, 0, ATYP_DOMAIN, &domain(ONION), 80))).await;
        let t = res.unwrap();
        assert_eq!(t.host, ONION);
        assert_eq!(t.port, 80);
        // Only the method selection so far; the final reply is the caller's.
        assert_eq!(out, vec![5, 0]);
    }

    #[tokio::test]
    async fn lowercases_host() {
        let up = ONION.to_uppercase();
        let (res, _) = run(full(request(1, 0, ATYP_DOMAIN, &domain(&up), 443))).await;
        assert_eq!(res.unwrap().host, ONION);
    }

    #[tokio::test]
    async fn refuses_when_no_auth_not_offered() {
        let (res, out) = run(vec![5, 1, 2]).await;
        assert!(matches!(res, Err(Rejected::Protocol(_))));
        assert_eq!(out, vec![5, 0xFF]);
    }

    #[tokio::test]
    async fn refuses_wrong_version() {
        let (res, out) = run(vec![4, 1, 0]).await;
        assert!(matches!(res, Err(Rejected::Protocol(Reply::GeneralFailure))));
        assert!(out.is_empty());
    }

    #[tokio::test]
    async fn refuses_non_connect_commands() {
        for cmd in [2u8, 3] {
            let (res, out) = run(full(request(cmd, 0, ATYP_DOMAIN, &domain(ONION), 80))).await;
            assert!(matches!(res, Err(Rejected::Protocol(Reply::CommandNotSupported))));
            assert_eq!(&out[2..4], &[5, 7]);
        }
    }

    #[tokio::test]
    async fn refuses_ip_literals_and_unknown_atyp() {
        for (atyp, addr) in [(ATYP_IPV4, vec![127, 0, 0, 1]), (ATYP_IPV6, vec![0u8; 16])] {
            let (res, out) = run(full(request(1, 0, atyp, &addr, 80))).await;
            assert!(matches!(res, Err(Rejected::Protocol(Reply::AddressTypeNotSupported))));
            assert_eq!(&out[2..4], &[5, 8]);
        }
        let (res, out) = run(full(request(1, 0, 0x09, &[], 80))).await;
        assert!(matches!(res, Err(Rejected::Protocol(Reply::AddressTypeNotSupported))));
        assert_eq!(&out[2..4], &[5, 8]);
    }

    #[tokio::test]
    async fn refuses_clearnet_names() {
        for name in ["example.com", "localhost", "evil.com.onion", "short.onion"] {
            let (res, out) = run(full(request(1, 0, ATYP_DOMAIN, &domain(name), 80))).await;
            assert!(matches!(res, Err(Rejected::Protocol(Reply::NotAllowed))), "{name}");
            assert_eq!(&out[2..4], &[5, 2], "{name}");
        }
    }

    #[tokio::test]
    async fn refuses_port_zero_and_nonzero_reserved() {
        let (res, out) = run(full(request(1, 0, ATYP_DOMAIN, &domain(ONION), 0))).await;
        assert!(matches!(res, Err(Rejected::Protocol(Reply::GeneralFailure))));
        assert_eq!(&out[2..4], &[5, 1]);
        let (res, _) = run(full(request(1, 1, ATYP_DOMAIN, &domain(ONION), 80))).await;
        assert!(matches!(res, Err(Rejected::Protocol(Reply::GeneralFailure))));
    }

    #[tokio::test]
    async fn truncated_input_is_io_error() {
        let mut v = full(request(1, 0, ATYP_DOMAIN, &domain(ONION), 80));
        v.truncate(v.len() - 1);
        let (res, _) = run(v).await;
        assert!(matches!(res, Err(Rejected::Io(_))));
    }

    #[tokio::test]
    async fn non_utf8_name_is_not_allowed() {
        let (res, out) = run(full(request(1, 0, ATYP_DOMAIN, &[3, 0xff, 0xfe, 0xfd], 80))).await;
        assert!(matches!(res, Err(Rejected::Protocol(Reply::NotAllowed))));
        assert_eq!(&out[2..4], &[5, 2]);
    }

    // ── server over a real Unix socket ───────────────────────────────

    /// Upstream double: echoes through an in-memory pipe, or fails with
    /// "host unreachable" when the host label starts with "z".
    struct Echo;
    impl Upstream for Echo {
        type Stream = tokio::io::DuplexStream;
        fn connect(
            &self,
            target: &Target,
        ) -> impl Future<Output = Result<Self::Stream, Reply>> + Send {
            let fail = target.host.starts_with('z');
            async move {
                if fail {
                    return Err(Reply::HostUnreachable);
                }
                let (a, mut b) = duplex(4096);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    loop {
                        match b.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if b.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
                Ok(a)
            }
        }
    }

    fn temp_socket(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("pz-socks-{}-{}", tag, std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("s")
    }

    async fn greet(c: &mut UnixStream) {
        c.write_all(&[5, 1, 0]).await.unwrap();
        let mut m = [0u8; 2];
        c.read_exact(&mut m).await.unwrap();
        assert_eq!(m, [5, 0]);
    }

    async fn dial(path: &std::path::Path, host: &str, port: u16) -> (UnixStream, [u8; 10]) {
        let mut c = UnixStream::connect(path).await.unwrap();
        greet(&mut c).await;
        c.write_all(&request(1, 0, ATYP_DOMAIN, &domain(host), port))
            .await
            .unwrap();
        let mut r = [0u8; 10];
        c.read_exact(&mut r).await.unwrap();
        (c, r)
    }

    #[tokio::test]
    async fn serves_over_unix_socket() {
        let path = temp_socket("echo");
        let listener = UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(serve(listener, Arc::new(Echo)));

        let (mut c, reply) = dial(&path, ONION, 80).await;
        assert_eq!(reply, encode_reply(Reply::Succeeded));
        c.write_all(b"hello onion").await.unwrap();
        let mut got = [0u8; 11];
        c.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello onion");

        // Upstream failure becomes the matching reply code.
        let zhost = format!("z{}.onion", "a".repeat(55));
        let (_c2, reply) = dial(&path, &zhost, 80).await;
        assert_eq!(reply, encode_reply(Reply::HostUnreachable));

        // Clearnet name refused with 0x02, nothing reaches the upstream.
        let (_c3, reply) = dial(&path, "example.com", 80).await;
        assert_eq!(reply, encode_reply(Reply::NotAllowed));

        server.abort();
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[tokio::test]
    async fn closes_connection_after_refusal() {
        let path = temp_socket("refuse");
        let listener = UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(serve(listener, Arc::new(Echo)));

        let (mut c, reply) = dial(&path, "example.com", 80).await;
        assert_eq!(reply, encode_reply(Reply::NotAllowed));
        let mut rest = Vec::new();
        c.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());

        server.abort();
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
