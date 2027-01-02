//! tokio glue: run the handshake over any byte stream and hand back an ordinary duplex stream that carries the PLAINTEXT relay
//! frames. The relay and the Rust client core then use the same framing code they used before the channel existed; only the
//! stream they are given differs.
//!
//! One task per connection pumps both directions (two independent futures in one `select!`, so a slow reader of one
//! direction never stalls the other). When either direction ends, or a record fails to authenticate, the task ends, the
//! socket halves are dropped and the plaintext side sees end of file.

use std::io;

use tokio::io::{duplex, split, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};

use crate::{client_start, server_accept, ChannelError, ClientRandom, Opener, PinnedKey, RelayKeys, Sealer, ServerRandom, KEY_ID_LEN, MSG1_LEN, MSG2_LEN};

/// Capacity of the in-process pipe between the pump and the frame code.
const PIPE_BYTES: usize = 64 * 1024;

fn bad(e: ChannelError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

/// What an accepted or opened channel gives the caller.
pub struct Channel {
    /// Plaintext relay frames, both directions.
    pub stream: DuplexStream,
    /// The value HELLO v5 signs.
    pub binding: [u8; 32],
}

fn pump<S>(stream: S, sealer: Sealer, opener: Opener) -> DuplexStream
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (app, chan) = duplex(PIPE_BYTES);
    tokio::spawn(async move {
        let (mut sr, mut sw) = split(stream);
        let (mut cr, mut cw) = split(chan);
        let mut opener = opener;
        let mut sealer = sealer;
        let incoming = async {
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                let n = match sr.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                let Ok(plain) = opener.push(&buf[..n]) else { return };
                if !plain.is_empty() && cw.write_all(&plain).await.is_err() {
                    return;
                }
            }
        };
        let outgoing = async {
            let mut buf = vec![0u8; crate::MAX_RECORD_PLAINTEXT];
            loop {
                let n = match cr.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                let Ok(wire) = sealer.seal(&buf[..n]) else { return };
                if sw.write_all(&wire).await.is_err() || sw.flush().await.is_err() {
                    return;
                }
            }
        };
        tokio::select! { _ = incoming => {}, _ = outgoing => {} }
        let _ = sw.shutdown().await;
    });
    app
}

/// Client: run the handshake against `pinned` over `stream`. Nothing is sent before msg1 and no plaintext relay frame is ever
/// written to `stream`: a failure is an `Err`, and the caller must drop the connection (never retry it without the channel).
pub async fn connect<S>(mut stream: S, pinned: &PinnedKey) -> io::Result<Channel>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (hs, msg1) = client_start(pinned, &ClientRandom::try_fresh().map_err(bad)?).map_err(bad)?;
    stream.write_all(&msg1).await?;
    stream.flush().await?;
    let mut msg2 = vec![0u8; MSG2_LEN];
    stream.read_exact(&mut msg2).await?;
    let session = hs.finish(&msg2).map_err(bad)?;
    let binding = session.binding();
    let (sealer, opener) = session.split();
    Ok(Channel { stream: pump(stream, sealer, opener), binding })
}

/// Relay: the first byte (`MAGIC`) was only peeked, the whole of msg1 is still in the stream.
pub async fn accept<S>(mut stream: S, keys: &[RelayKeys]) -> io::Result<(Channel, [u8; KEY_ID_LEN])>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut msg1 = vec![0u8; MSG1_LEN];
    stream.read_exact(&mut msg1).await?;
    let (msg2, session, key_id) = server_accept(keys, &msg1, &ServerRandom::try_fresh().map_err(bad)?).map_err(bad)?;
    stream.write_all(&msg2).await?;
    stream.flush().await?;
    let binding = session.binding();
    let (sealer, opener) = session.split();
    Ok((Channel { stream: pump(stream, sealer, opener), binding }, key_id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn frames_cross_a_channel_in_both_directions() {
        let keys = vec![RelayKeys::generate()];
        let pinned = keys[0].public().clone();
        let (a, b) = tokio::io::duplex(1 << 20);
        let server = tokio::spawn(async move {
            let (mut ch, _) = accept(b, &keys).await.unwrap();
            let mut buf = vec![0u8; 100_000];
            ch.stream.read_exact(&mut buf).await.unwrap();
            ch.stream.write_all(b"pong").await.unwrap();
            (buf, ch.binding)
        });
        let mut ch = connect(a, &pinned).await.unwrap();
        let big: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        ch.stream.write_all(&big).await.unwrap();
        let mut pong = [0u8; 4];
        ch.stream.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"pong");
        let (got, binding) = server.await.unwrap();
        assert_eq!(got, big);
        assert_eq!(binding, ch.binding);
    }

    #[tokio::test]
    async fn the_client_refuses_an_impostor_and_sends_no_plaintext() {
        let real = RelayKeys::generate();
        let pinned = real.public().clone();
        let impostor = vec![RelayKeys::generate()];
        let (a, b) = tokio::io::duplex(1 << 20);
        let server = tokio::spawn(async move { accept(b, &impostor).await.err().map(|e| e.kind()) });
        let r = connect(a, &pinned).await;
        assert!(r.is_err());
        // The impostor did not even find a key with that id.
        assert!(server.await.unwrap().is_some());
    }
}
