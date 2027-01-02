//! The review contact as a service. Configuration comes from the environment (systemd `Environment=`):
//!
//! * `PIZZINI_RC_STATE_DIR` state directory (default `/var/lib/pizzini-review-contact`)
//! * `PIZZINI_RC_SOCKS` the local Tor SOCKS5 port (default `127.0.0.1:9050`)
//! * `PIZZINI_RC_STATUS_FILE` file the watch script reads (default none)
//! * `PIZZINI_RC_DIAG=1` print the messenger's diagnostic lines (they carry no content)
//!
//! `pizzini-review-contact card` prints the card of a state directory that was started once.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use pizzini_client_core::client::Timing;
use pizzini_client_core::fleet::trusted_relays;
use pizzini_client_core::messenger::AcceptUnknown;
use pizzini_review_contact::bot::Limits;
use pizzini_review_contact::node::{self, NodeConfig, CARD_FILE};
use pizzini_review_contact::socks::SocksConnector;

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).ok().filter(|v| !v.is_empty()).unwrap_or_else(|| default.to_string())
}

#[tokio::main]
async fn main() {
    let state_dir = PathBuf::from(env_or("PIZZINI_RC_STATE_DIR", "/var/lib/pizzini-review-contact"));
    if std::env::args().nth(1).as_deref() == Some("card") {
        match std::fs::read_to_string(state_dir.join(CARD_FILE)) {
            Ok(c) => print!("{c}"),
            Err(e) => {
                eprintln!("no card yet ({e}); start the service once");
                std::process::exit(1);
            }
        }
        return;
    }
    let socks: SocketAddr = match env_or("PIZZINI_RC_SOCKS", "127.0.0.1:9050").parse() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("PIZZINI_RC_SOCKS is not an address: {e}");
            std::process::exit(2);
        }
    };
    let status_file = std::env::var("PIZZINI_RC_STATUS_FILE").ok().filter(|v| !v.is_empty()).map(PathBuf::from);
    let cfg = NodeConfig {
        state_dir,
        relays: trusted_relays(),
        connector: Arc::new(SocksConnector::new(socks)),
        timing: Timing::default(),
        tick_interval: Some(Duration::from_secs(30)),
        accept: AcceptUnknown::default(),
        limits: Limits::default(),
        // A reviewer waits for the answer; the 25 s of the apps hide the group size from a relay, which a public contact needn't.
        group_jitter: Duration::from_secs(1),
        status_file,
        maintenance_every: Duration::from_secs(600),
    };
    let mut node = match node::start(cfg).await {
        Ok(n) => n,
        Err(e) => {
            eprintln!("start failed: {e}");
            std::process::exit(1);
        }
    };
    eprintln!("pizzini-review-contact started; card published; relays {}", node.client.links().len());
    // The work runs in background tasks. A stop signal ends the process, and the state on disk is complete at every moment.
    // A task that ends by itself does too, with an error, so that systemd starts the service again.
    let why = node.task_ended().await;
    eprintln!("{why}; giving up");
    std::process::exit(1);
}
