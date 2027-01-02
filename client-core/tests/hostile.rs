//! Hostile input: nothing the relay (or a man in the middle of a relay
//! connection) can send may panic, hang, or allocate more than the input is
//! worth. Property tests with `proptest` are not used because proptest is not
//! in `Cargo.lock` (adding it would add a dependency tree to a security
//! product for a test); this is a deterministic random corpus instead: a
//! fixed seed, so a failure reproduces, with three input families.
//!
//! 1. uniformly random bytes of random length, with the frame type byte biased
//!    to the real types so the parsers get past their first check;
//! 2. valid frames with random single byte changes, truncations and
//!    extensions (the inputs closest to valid are the ones that reach deepest);
//! 3. random byte streams cut at random places into the incremental reader.
//!
//! Invariants checked on every input: no panic; if `decode` accepts, the
//! re-encoded bytes decode to the same frame (a canonical form exists); if
//! `parse_incoming` yields a frame, the strict decoder, where it accepts the
//! same bytes, agrees on the fields.

use pizzini_client_core::wire::{
    encode_framed, parse_incoming, Direction, Frame, FrameReader, Incoming, MAX_FRAME_BYTES,
};
use rand::rngs::StdRng;
use rand::{Rng, RngCore, SeedableRng};

const ITERATIONS: usize = 150_000;

fn seeds() -> Vec<Vec<u8>> {
    // Valid frames in both versions, built by the encoder under test.
    use pizzini_client_core::wire::*;
    let id = vec![9u8; 33];
    let mut out = Vec::new();
    for v in [3u8, 4] {
        let routed = Routed { to: id.clone(), to_device: 2, ttl: 60, token: vec![1; 52], sealed: vec![5; 40] };
        out.push(Frame::Send(routed.clone()).encode(v).unwrap());
        out.push(Frame::Ack(routed).encode(v).unwrap());
        out.push(
            Frame::BundleRequest(BundleRequest { to: id.clone(), to_device: 2, from: id.clone(), from_device: 3, hashcash_nonce: 77 })
                .encode(v)
                .unwrap(),
        );
        let fa = FromAddressed { to: id.clone(), to_device: 2, from: id.clone(), from_device: 3, rest: vec![8; 30] };
        out.push(Frame::BundleResponse(fa.clone()).encode(v).unwrap());
        out.push(Frame::ChainSeedDelivery(fa).encode(v).unwrap());
        out.push(
            Frame::Hello(Hello {
                version: v,
                peer_id: id.clone(),
                verify_key: vec![7; 33],
                timestamp: 1_800_000_000,
                nonce: vec![3; 16],
                device_id: if v == 4 { 2 } else { 1 },
                device_pub: if v == 4 { vec![4; 33] } else { vec![] },
                list: if v == 4 { vec![6; 100] } else { vec![] },
                signature: vec![1; 64],
                device_signature: if v == 4 { vec![2; 64] } else { vec![] },
                q_cert: vec![],
                q_signature: vec![],
            })
            .encode(v)
            .unwrap(),
        );
    }
    out.push(Frame::RegisterPush { token: (1..=32).collect() }.encode(4).unwrap());
    out.push(Frame::StatusRequest.encode(4).unwrap());
    out.push(Frame::DeregisterPush.encode(4).unwrap());
    out.push(Frame::Cover { body: vec![0xAB; 256] }.encode(4).unwrap());
    out.push(Frame::RegisterChain { chain_id: [1; 16], root: [2; 32], length: 16384, version: 0 }.encode(4).unwrap());
    out.push(Frame::DeregisterChain { chain_id: [3; 16], mode: 1 }.encode(4).unwrap());
    out.push(Frame::ChainNotice { reason: 17, chain_id: [4; 16] }.encode(4).unwrap());
    out.push(
        Frame::StatusResponse(StatusResponse {
            protocol_version: 4,
            git_dirty: 0,
            crate_version: b"1.0.0".to_vec(),
            git_sha: vec![b'a'; 40],
            binary_sha256: [9; 32],
        })
        .encode(4)
        .unwrap(),
    );
    out
}

fn check(payload: &[u8]) {
    for dir in [Direction::ToRelay, Direction::FromRelay] {
        for version in [3u8, 4] {
            if let Ok(f) = Frame::decode(dir, version, payload) {
                let enc = f.encode(version).expect("a decoded frame must re-encode");
                let again = Frame::decode(dir, version, &enc).expect("canonical form must decode");
                assert_eq!(f, again, "decode(encode(decode(x))) != decode(x) for {payload:?}");
                if let Frame::Hello(h) = &f {
                    // A HELLO names its own version, whatever `version` says.
                    assert_eq!(enc, Frame::Hello(h.clone()).encode(5 - version).unwrap());
                }
            }
        }
    }
    for version in [3u8, 4] {
        // Must not panic; the result is checked against the strict decoder below.
        if let Some(inc) = parse_incoming(version, payload) {
            if let Ok(strict) = Frame::decode(Direction::FromRelay, version, payload) {
                match (inc, strict) {
                    (Incoming::Send { sealed }, Frame::Send(r)) | (Incoming::Ack { sealed }, Frame::Ack(r)) => assert_eq!(sealed, r.sealed),
                    (Incoming::BundleRequest { from, from_device }, Frame::BundleRequest(b)) => {
                        assert_eq!((from, from_device), (b.from, b.from_device))
                    }
                    (Incoming::BundleResponse { from, from_device, bundle }, Frame::BundleResponse(f)) => {
                        assert_eq!((from, from_device, bundle), (f.from, f.from_device, f.rest))
                    }
                    (Incoming::ChainSeed { from, from_device, sealed }, Frame::ChainSeedDelivery(f)) => {
                        assert_eq!((from, from_device, sealed), (f.from, f.from_device, f.rest))
                    }
                    (Incoming::Status(s), Frame::StatusResponse(r)) => {
                        assert_eq!((s.protocol_version, s.git_dirty, s.binary_sha256), (r.protocol_version, r.git_dirty, r.binary_sha256))
                    }
                    (Incoming::ChainNotice { reason, chain_id }, Frame::ChainNotice { reason: r, chain_id: c }) => {
                        assert_eq!((reason, chain_id), (r, c))
                    }
                    (a, b) => panic!("lenient and strict parse disagree: {a:?} vs {b:?}"),
                }
            }
        }
    }
}

#[test]
fn random_bytes_never_panic() {
    let mut rng = StdRng::seed_from_u64(0x5051_5A5A_0001);
    for _ in 0..ITERATIONS {
        let len = match rng.random_range(0..10) {
            0 => 0,
            1..=6 => rng.random_range(1..80),
            7..=8 => rng.random_range(80..400),
            _ => rng.random_range(400..3000),
        };
        let mut b = vec![0u8; len];
        rng.fill_bytes(&mut b);
        if !b.is_empty() && rng.random_bool(0.85) {
            b[0] = rng.random_range(0..16);
        }
        // Lengths are the interesting bytes: make u16 prefixes small or huge on purpose.
        if b.len() > 4 && rng.random_bool(0.5) {
            let i = rng.random_range(1..b.len() - 1);
            let pick = [0u8, 1, 0x21, 0x40, 0xFF][rng.random_range(0..5)];
            b[i] = pick;
        }
        check(&b);
    }
}

#[test]
fn mutated_valid_frames_never_panic() {
    let mut rng = StdRng::seed_from_u64(0x5051_5A5A_0002);
    let seeds = seeds();
    for s in &seeds {
        check(s); // the unmodified frame is the baseline
    }
    for _ in 0..ITERATIONS {
        let mut b = seeds[rng.random_range(0..seeds.len())].clone();
        for _ in 0..rng.random_range(1..4) {
            match rng.random_range(0..5) {
                0 if !b.is_empty() => {
                    let i = rng.random_range(0..b.len());
                    b[i] ^= 1 << rng.random_range(0..8);
                }
                1 if !b.is_empty() => {
                    let i = rng.random_range(0..b.len());
                    b[i] = rng.random();
                }
                2 => {
                    let n = rng.random_range(0..=b.len());
                    b.truncate(n);
                }
                3 => {
                    let n = rng.random_range(1..40);
                    let mut tail = vec![0u8; n];
                    rng.fill_bytes(&mut tail);
                    b.extend_from_slice(&tail);
                }
                _ if !b.is_empty() => {
                    let i = rng.random_range(0..b.len());
                    b.remove(i);
                }
                _ => {}
            }
        }
        check(&b);
    }
}

#[test]
fn frame_types_outside_the_catalogue_are_refused_in_both_directions() {
    for t in 0u8..=255 {
        for dir in [Direction::ToRelay, Direction::FromRelay] {
            let r = Frame::decode(dir, 4, &[t]);
            if !(1..=13).contains(&t) || t == 7 {
                assert!(r.is_err(), "type {t} must not decode");
            }
        }
        assert!(parse_incoming(4, &[t]).is_none(), "a bare type byte is never a frame");
    }
    assert!(Frame::decode(Direction::ToRelay, 4, &[]).is_err());
}

#[test]
fn encoders_refuse_what_does_not_fit_instead_of_truncating() {
    use pizzini_client_core::wire::*;
    let big = vec![0u8; 70_000];
    let r = Routed { to: big.clone(), to_device: 1, ttl: 1, token: vec![], sealed: vec![] };
    assert_eq!(Frame::Send(r).encode(4), Err(WireError::TooLong("peer id")));
    let r = Routed { to: vec![1; 33], to_device: 6, ttl: 1, token: vec![], sealed: vec![] };
    assert_eq!(Frame::Send(r.clone()).encode(4), Err(WireError::BadDevice));
    assert!(Frame::Send(r).encode(3).is_ok(), "version 3 has no device field");
    let r = Routed { to: vec![1; 33], to_device: 1, ttl: 1, token: vec![], sealed: vec![0; 1024 * 1024] };
    assert_eq!(Frame::Send(r).encode(4), Err(WireError::TooLong("frame")));
    assert_eq!(encode_framed(&vec![0; MAX_FRAME_BYTES as usize + 1]), Err(WireError::TooLong("frame")));
    assert!(encode_framed(&vec![0; MAX_FRAME_BYTES as usize]).is_ok());
}

fn run_reader(stream: &[u8], chunks: &[usize]) -> (Vec<Vec<u8>>, bool) {
    // A synchronous driver for the async reader: a fixed byte source delivering the given chunk sizes.
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, ReadBuf};
    struct Src {
        data: Vec<u8>,
        pos: usize,
        chunks: Vec<usize>,
        i: usize,
    }
    impl AsyncRead for Src {
        fn poll_read(mut self: Pin<&mut Self>, _: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
            if self.pos >= self.data.len() {
                return Poll::Ready(Ok(()));
            }
            let want = self.chunks[self.i % self.chunks.len()].max(1);
            self.i += 1;
            let n = want.min(buf.remaining()).min(self.data.len() - self.pos);
            let end = self.pos + n;
            buf.put_slice(&self.data[self.pos..end]);
            self.pos = end;
            Poll::Ready(Ok(()))
        }
    }
    let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
    rt.block_on(async {
        let mut r = FrameReader::new(Src { data: stream.to_vec(), pos: 0, chunks: chunks.to_vec(), i: 0 });
        let mut frames = Vec::new();
        loop {
            match r.next_frame().await {
                Ok(Some(f)) => frames.push(f),
                Ok(None) => return (frames, false),
                Err(_) => return (frames, true),
            }
        }
    })
}

#[test]
fn frame_reader_is_independent_of_chunking_and_bounded() {
    let mut rng = StdRng::seed_from_u64(0x5051_5A5A_0003);
    for _ in 0..400 {
        // A valid stream of 1..8 frames of assorted sizes (including empty).
        let mut stream = Vec::new();
        let mut want = Vec::new();
        for _ in 0..rng.random_range(1..8) {
            let n = rng.random_range(0..3000);
            let mut p = vec![0u8; n];
            rng.fill_bytes(&mut p);
            stream.extend_from_slice(&encode_framed(&p).unwrap());
            want.push(p);
        }
        let chunks: Vec<usize> = (0..rng.random_range(1..6)).map(|_| rng.random_range(1..700)).collect();
        let (got, failed) = run_reader(&stream, &chunks);
        assert!(!failed);
        assert_eq!(got, want, "chunking {chunks:?} must not change the frames");
        // The same stream cut short loses only the unfinished tail, silently.
        let cut = rng.random_range(0..stream.len());
        let (got, failed) = run_reader(&stream[..cut], &chunks);
        assert!(!failed);
        assert!(got.len() <= want.len() && got.iter().zip(&want).all(|(a, b)| a == b));
    }
    // A hostile length is refused from the four length bytes alone, before any body arrives.
    for len in [MAX_FRAME_BYTES + 1, u32::MAX, 0x8000_0000] {
        let (got, failed) = run_reader(&len.to_be_bytes(), &[1, 1, 1, 1]);
        assert!(got.is_empty() && failed, "length {len}");
    }
    // Random garbage as a stream: no panic, and every frame it yields is within the limit.
    for _ in 0..2000 {
        let mut g = vec![0u8; rng.random_range(0..2000)];
        rng.fill_bytes(&mut g);
        let (frames, _) = run_reader(&g, &[rng.random_range(1..300)]);
        assert!(frames.iter().all(|f| f.len() <= MAX_FRAME_BYTES as usize));
    }
}
