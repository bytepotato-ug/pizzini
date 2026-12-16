//! Where the relay may listen.
//!
//! In production the relay sits behind a local Tor hidden service and nothing
//! else may reach it. A listen address copied from a development setup, such as
//! `0.0.0.0:7777`, would put the relay (and its health port) on every network
//! interface of the host without any message. So both addresses must be
//! loopback unless the operator says in so many words that this is wanted, for
//! app tests on a local network.
//!
//! Pure functions of the address and the switch, tested without a socket.

use std::net::SocketAddr;

/// The switch that allows a listen address on other interfaces than loopback.
pub const ALLOW_NONLOOPBACK_VAR: &str = "PIZZINI_RELAY_ALLOW_NONLOOPBACK";

/// Whether the switch value turns the exception on: `1` or `true`.
pub fn allow_nonloopback(value: Option<&str>) -> bool {
    matches!(value.map(str::trim), Some("1") | Some("true") | Some("TRUE") | Some("True"))
}

/// Accept `addr` for the variable `var`, or say why not.
pub fn check(var: &str, addr: &SocketAddr, allow_nonloopback: bool) -> Result<(), String> {
    if allow_nonloopback || addr.ip().is_loopback() {
        return Ok(());
    }
    Err(format!(
        "{var}={addr} is not a loopback address; the relay is meant to be reachable only through the local Tor service. Set {ALLOW_NONLOOPBACK_VAR}=1 to listen on other interfaces on purpose (development only)"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(addr: &str, allow: bool) -> bool {
        check("PIZZINI_RELAY_BIND", &addr.parse().unwrap(), allow).is_ok()
    }

    #[test]
    fn loopback_is_always_fine() {
        for a in ["127.0.0.1:7777", "127.1.2.3:7777", "[::1]:7777"] {
            assert!(ok(a, false), "{a}");
        }
    }

    #[test]
    fn other_interfaces_need_the_switch() {
        for a in ["0.0.0.0:7777", "[::]:7777", "192.168.1.5:7777", "[::ffff:127.0.0.1]:7777", "[fe80::1]:7777"] {
            assert!(!ok(a, false), "{a}");
            assert!(ok(a, true), "{a}");
        }
    }

    #[test]
    fn the_refusal_names_the_variable_and_the_way_out() {
        let e = check("PIZZINI_RELAY_HEALTH_BIND", &"0.0.0.0:7778".parse().unwrap(), false).unwrap_err();
        assert!(e.contains("PIZZINI_RELAY_HEALTH_BIND=0.0.0.0:7778"));
        assert!(e.contains(ALLOW_NONLOOPBACK_VAR));
    }

    #[test]
    fn only_one_and_true_turn_the_switch_on() {
        assert!(allow_nonloopback(Some("1")));
        assert!(allow_nonloopback(Some("true")));
        assert!(!allow_nonloopback(Some("0")));
        assert!(!allow_nonloopback(Some("")));
        assert!(!allow_nonloopback(Some("yes")));
        assert!(!allow_nonloopback(None));
    }
}
