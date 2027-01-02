//! Check the review contact from the outside, the way a reviewer uses it: paste the card, write, send a file, open a group.
//!
//!   pizzini-review-probe <card text> [--socks 127.0.0.1:9050] [--no-group] [--no-file] [--timeout-secs 240]
//!
//! With the `arti` feature and without `--socks` the relays are dialled through the in-process Arti client (what the apps do).
//! Exit 0 only when every step was answered.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use pizzini_client_core::client::Timing;
use pizzini_client_core::connector::Connector;
use pizzini_client_core::fleet::trusted_relays;
use pizzini_review_contact::probe::{run, ProbeConfig, Steps};
use pizzini_review_contact::socks::SocksConnector;

fn socks_address(value: Option<String>) -> Result<SocketAddr, String> {
    let value = value.ok_or("--socks needs an address (host:port)")?;
    value.parse().map_err(|_| format!("--socks: not an IP address and port: {value}"))
}

#[tokio::main]
async fn main() {
    let mut card = None;
    let mut socks: Option<SocketAddr> = None;
    let mut steps = Steps::default();
    let mut timeout = 240u64;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            // A typo must not quietly dial another way.
            "--socks" => match socks_address(args.next()) {
                Ok(addr) => socks = Some(addr),
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(2);
                }
            },
            "--no-group" => steps.group = false,
            "--no-file" => steps.file = false,
            "--timeout-secs" => timeout = args.next().and_then(|v| v.parse().ok()).unwrap_or(240),
            other if other.starts_with("pizzini1://") => card = Some(other.to_string()),
            other => {
                eprintln!("unknown argument {other}");
                std::process::exit(2);
            }
        }
    }
    let Some(card) = card else {
        eprintln!("usage: pizzini-review-probe <pizzini1://… card> [--socks host:port] [--no-group] [--no-file] [--timeout-secs N]");
        std::process::exit(2);
    };
    let connector: Arc<dyn Connector> = match socks {
        Some(addr) => Arc::new(SocksConnector::new(addr)),
        None => arti_connector(),
    };
    let cfg = ProbeConfig { relays: trusted_relays(), connector, timing: Timing::default(), card, step_timeout: Duration::from_secs(timeout), steps };
    match run(cfg).await {
        Ok(lines) => {
            for l in lines {
                println!("ok: {l}");
            }
        }
        Err(e) => {
            eprintln!("FAILED: {e}");
            std::process::exit(1);
        }
    }
}

#[cfg(feature = "arti")]
fn arti_connector() -> Arc<dyn Connector> {
    let dir = std::env::temp_dir().join(format!("pizzini-probe-{}", std::process::id()));
    let (state, cache) = (dir.join("state"), dir.join("cache"));
    std::fs::create_dir_all(&state).and_then(|_| std::fs::create_dir_all(&cache)).expect("temp dirs");
    let sock = dir.join("s");
    if let Err(e) = pizzini_crypto_core::tor::start(&state, &cache, &sock) {
        eprintln!("could not start the embedded Tor client: {e:?}");
        std::process::exit(1);
    }
    Arc::new(pizzini_client_core::connector::ArtiConnector)
}

#[cfg(not(feature = "arti"))]
fn arti_connector() -> Arc<dyn Connector> {
    eprintln!("no Tor client: pass --socks <host:port> or build with --features arti");
    std::process::exit(2);
}

#[cfg(test)]
mod tests {
    use super::socks_address;

    #[test]
    fn a_socks_address_that_cannot_be_read_is_an_error() {
        assert!(socks_address(Some("127.0.0.1:9050".into())).is_ok());
        for bad in [None, Some(String::new()), Some("localhost".into()), Some("127.0.0.1".into())] {
            assert!(socks_address(bad.clone()).is_err(), "{bad:?}");
        }
    }
}
