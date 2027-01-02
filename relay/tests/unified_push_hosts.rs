//! Start-up with `PIZZINI_RELAY_UNIFIED_PUSH_HOSTS`: a list the relay cannot
//! read stops it, and without the variable every public host stays allowed.

use std::io::BufRead;
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn relay(hosts: Option<&str>) -> (Child, tempfile::TempDir) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    let state = tempfile::tempdir().unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_pizzini-relay"));
    cmd.env("PIZZINI_RELAY_BIND", format!("127.0.0.1:{port}"))
        .env("PIZZINI_RELAY_HEALTH_BIND", "off")
        .env("PIZZINI_RELAY_STATE_DIR", state.path())
        .env_remove("PIZZINI_RELAY_UNIFIED_PUSH_HOSTS")
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Some(hosts) = hosts {
        cmd.env("PIZZINI_RELAY_UNIFIED_PUSH_HOSTS", hosts);
    }
    (cmd.spawn().expect("spawn relay"), state)
}

/// The start-up line about UnifiedPush.
fn announcement(hosts: Option<&str>) -> String {
    startup_line(hosts, "unified push:")
}

fn startup_line(hosts: Option<&str>, about: &str) -> String {
    let (mut child, _state) = relay(hosts);
    let lines = std::io::BufReader::new(child.stdout.take().unwrap()).lines();
    let line = lines.map_while(Result::ok).find(|l| l.contains(about));
    let _ = child.kill();
    let _ = child.wait();
    line.expect(about)
}

#[test]
fn an_unusable_list_stops_the_relay() {
    for bad in ["", "ntfy", "ntfy.sh,", "127.0.0.1", "https://ntfy.sh"] {
        let (mut child, _state) = relay(Some(bad));
        let deadline = Instant::now() + Duration::from_secs(20);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break Some(status);
            }
            if Instant::now() > deadline {
                break None;
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        let _ = child.kill();
        let _ = child.wait();
        assert!(status.is_some_and(|s| !s.success()), "{bad:?}");
    }
}

#[test]
fn the_start_says_which_hosts_are_allowed() {
    assert!(announcement(Some("NTFY.sh, push.example.org")).ends_with("these hosts only: ntfy.sh, push.example.org)"));
    assert!(announcement(None).ends_with("of public hosts only)"));
}

#[test]
fn the_start_says_that_peer_diagnostics_are_off() {
    assert!(startup_line(None, "peer diagnostics:").ends_with("OFF"));
}
