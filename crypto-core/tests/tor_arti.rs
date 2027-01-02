//! Integration tests for the in-process Tor client (feature `arti`).
//!
//! `lifecycle_and_socks_policy` needs no network: it starts the real
//! client and server, checks the socket file and its mode, that the SOCKS
//! layer refuses everything that is not an onion address, and that stop
//! and a second start work (the state directory lock is released).
//!
//! `live_bootstrap_and_onion_connect` is ignored by default. It
//! bootstraps for real and fetches the Tor Project onion service:
//!
//!   cargo test -p pizzini-crypto-core --features arti --test tor_arti \
//!       -- --ignored --nocapture

#![cfg(feature = "arti")]

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use pizzini_crypto_core::tor::{self, StartError};

const TOR_PROJECT_ONION: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pz-arti-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // The socket is only bound in a directory closed to everyone else.
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

/// Blocking SOCKS5 CONNECT with a domain target. Returns the reply code
/// and the open stream.
fn socks_connect(sock: &Path, host: &str, port: u16) -> (u8, UnixStream) {
    let mut s = UnixStream::connect(sock).expect("connect to SOCKS socket");
    s.set_read_timeout(Some(Duration::from_secs(150))).unwrap();
    s.write_all(&[5, 1, 0]).unwrap();
    let mut m = [0u8; 2];
    s.read_exact(&mut m).unwrap();
    assert_eq!(m, [5, 0]);
    let mut req = vec![5, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).unwrap();
    let mut r = [0u8; 10];
    s.read_exact(&mut r).unwrap();
    assert_eq!(r[0], 5);
    (r[1], s)
}

#[test]
fn lifecycle_and_socks_policy() {
    let dir = scratch("life");
    let state = dir.join("state");
    let cache = dir.join("cache");
    let sock = dir.join("s");

    assert_eq!(tor::retire_circuits(), Err(StartError::InvalidArg), "not running yet");

    tor::start(&state, &cache, &sock).expect("start");
    // Idempotent.
    tor::start(&state, &cache, &sock).expect("second start is a no-op");

    let mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "socket must be owner only");
    let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode & 0o077, 0, "scratch dir must be private");

    // Policy: nothing but onion addresses, decided before any network use.
    assert_eq!(socks_connect(&sock, "example.com", 80).0, 0x02);
    assert_eq!(socks_connect(&sock, "localhost", 80).0, 0x02);
    assert_eq!(socks_connect(&sock, &format!("{}.onion", "a".repeat(16)), 80).0, 0x02);

    // IP literal is refused with 0x08.
    let mut s = UnixStream::connect(&sock).unwrap();
    s.write_all(&[5, 1, 0]).unwrap();
    let mut m = [0u8; 2];
    s.read_exact(&mut m).unwrap();
    s.write_all(&[5, 1, 0, 1, 93, 184, 216, 34, 0, 80]).unwrap();
    let mut r = [0u8; 10];
    s.read_exact(&mut r).unwrap();
    assert_eq!(r[1], 0x08);

    // Status is readable while bootstrapping, never above 99 until ready.
    let st = tor::status();
    assert!(st.percent <= 100);
    if !st.ready {
        assert!(st.percent <= 99);
    }

    tor::retire_circuits().expect("retire while running");

    tor::stop();
    assert!(!sock.exists(), "socket file must be removed on stop");
    tor::stop(); // idempotent
    assert_eq!(tor::status().percent, 0);

    // A fresh start from the same directories works: the lock is gone.
    tor::start(&state, &cache, &sock).expect("restart after stop");
    assert!(sock.exists());
    tor::stop();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore = "needs the Tor network"]
fn live_bootstrap_and_onion_connect() {
    let dir = scratch("live");
    let state = dir.join("state");
    let cache = dir.join("cache");
    let sock = dir.join("s");

    let t0 = Instant::now();
    tor::start(&state, &cache, &sock).expect("start");
    let deadline = t0 + Duration::from_secs(240);
    let mut last = 255u8;
    while !tor::status().ready {
        let st = tor::status();
        if st.percent != last {
            eprintln!("  {:>6.1}s  {:>3}%  {}", t0.elapsed().as_secs_f32(), st.percent, st.label);
            last = st.percent;
        }
        assert!(Instant::now() < deadline, "bootstrap did not finish in 240 s: {st:?}");
        std::thread::sleep(Duration::from_millis(100));
    }
    let boot = t0.elapsed();
    eprintln!("bootstrap to ready: {:.2}s", boot.as_secs_f32());

    let t1 = Instant::now();
    let (code, mut s) = socks_connect(&sock, TOR_PROJECT_ONION, 80);
    assert_eq!(code, 0, "SOCKS reply for the Tor Project onion");
    let connect = t1.elapsed();
    eprintln!("onion connect: {:.2}s", connect.as_secs_f32());
    s.write_all(
        format!("HEAD / HTTP/1.1\r\nHost: {TOR_PROJECT_ONION}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .unwrap();
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    let head = String::from_utf8_lossy(&buf);
    eprintln!("response line: {}", head.lines().next().unwrap_or(""));
    assert!(head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.1 30"), "{head}");

    tor::stop();
    let _ = std::fs::remove_dir_all(&dir);
}
