//! Measurements behind the panic policy of docs/ANDROID.md 3.3 (point 2).
//!
//! Build the same example under both panic strategies and compare:
//!
//! ```text
//! CARGO_PROFILE_RELEASE_PANIC=abort  cargo run --release -p pizzini-client-core --example panic_probe -- supervised
//! CARGO_PROFILE_RELEASE_PANIC=unwind cargo run --release -p pizzini-client-core --example panic_probe -- supervised
//! ```
//!
//! Modes:
//!   supervised  a long lived task panics twice; `run_supervised` (the supervisor the relay links
//!               run under) restarts it. Under `abort` the process dies at the first panic.
//!   extern      a panic inside an `extern "C"` function, the boundary of the C ABI and of the
//!               UniFFI scaffolding. Both strategies must end the process there (no unwinding
//!               into a foreign frame), which is what makes `unwind` memory safe for the FFI.
//!   bench       the codec hot path (encode, strict decode, client side parse) of a 1 KiB SEND,
//!               to show what the unwinding tables cost in speed.

use std::time::{Duration, Instant};

use pizzini_client_core::client::run_supervised;
use pizzini_client_core::wire::{parse_incoming, Direction, Frame, Incoming, Routed};

extern "C" fn boom() {
    panic!("panic inside extern C");
}

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_default();
    match mode.as_str() {
        "supervised" => {
            let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
            let restarts = rt.block_on(run_supervised(
                |n| async move {
                    if n < 2 {
                        panic!("injected fault {n}");
                    }
                },
                Duration::from_millis(1),
            ));
            println!("supervised: task finished after {restarts} restarts, process alive");
        }
        "extern" => {
            println!("extern: calling a function that panics inside extern \"C\"");
            boom();
            println!("extern: SURVIVED (this line must never print)");
        }
        "bench" => {
            let routed = Routed { to: vec![9; 33], to_device: 2, ttl: 3600, token: vec![1; 52], sealed: vec![5; 1024] };
            let frame = Frame::Send(routed);
            let n = 2_000_000u64;
            let t = Instant::now();
            let mut sink = 0usize;
            for _ in 0..n {
                let enc = frame.encode(4).unwrap();
                let dec = Frame::decode(Direction::FromRelay, 4, &enc).unwrap();
                sink += matches!(std::hint::black_box(parse_incoming(4, &enc)), Some(Incoming::Send { .. })) as usize;
                sink += std::hint::black_box(dec).frame_type() as usize;
            }
            let secs = t.elapsed().as_secs_f64();
            println!("bench: {n} iterations of encode+decode+parse in {secs:.3} s = {:.0} ops/s (sink {sink})", n as f64 / secs);
        }
        other => {
            eprintln!("usage: panic_probe supervised|extern|bench (got {other:?})");
            std::process::exit(2);
        }
    }
}
