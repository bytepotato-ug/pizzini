//! The relay fleet: onion address validation, the compile time list of trusted
//! relays, the relay scoped delivery token namespace, and the fanout verdict.
//!
//! Source of truth: `swift/Sources/PizziniCryptoCore/RelayRegistry.swift`
//! (`OnionHost`, `RelayRegistry.trusted`) and the fanout verdict at the end of
//! `RelayClient.swift` (`RelayOutcome`, `SendVerdict`, `relayFanoutVerdict`).

use std::time::Duration;

pub use pizzini_relay_channel::PinnedKey;

/// Identity of one relay (`RelayDescriptor`): the user facing label, the onion
/// host and the port. Equal when all three are.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RelayDescriptor {
    pub label: String,
    pub host: String,
    pub port: u16,
    /// The post-quantum channel keys the app pins for this relay, newest first (PROTOCOL 7.14.1, 7.14.7). Empty: no key is
    /// known and the connection is the plain one. NOT empty: every connection to this relay opens with the channel handshake
    /// and fails closed if it cannot complete, it never falls back to the plain protocol (downgrade resistance, 7.14.6).
    pub pq_keys: Vec<PinnedKey>,
}

impl RelayDescriptor {
    pub fn new(label: &str, host: &str, port: u16) -> Self {
        Self { label: label.to_string(), host: host.to_string(), port, pq_keys: Vec::new() }
    }

    pub fn with_pq_keys(mut self, keys: Vec<PinnedKey>) -> Self {
        self.pq_keys = keys;
        self
    }
}

/// The channel keys bundled for the production relays, as `(host, lowercase hex of the pinned key blobs, newest first)`.
/// EMPTY until the relay operator has generated the keys ON the relay host and the lead has put their public halves here
/// together with the same fingerprints in the transparency log entry (docs/PROTOCOL.md 7.14.7). The Swift twin is
/// `RelayRegistry.pinnedChannelKeys`; the two lists must carry the same keys.
pub const BUNDLED_PQ_KEYS: &[(&str, &[&str])] = &[];

/// The bundled keys of `host` (parsed and validated; an entry that does not validate is dropped and is a bug the test
/// `bundled_keys_are_valid` catches).
pub fn bundled_pq_keys(host: &str) -> Vec<PinnedKey> {
    BUNDLED_PQ_KEYS
        .iter()
        .filter(|(h, _)| *h == host)
        .flat_map(|(_, keys)| keys.iter())
        .filter_map(|k| PinnedKey::from_hex(k).ok())
        .collect()
}

/// Default relay port (`RelayDescriptor.init(port: = 7777)`).
pub const DEFAULT_RELAY_PORT: u16 = 7777;

/// The bundled production fleet (`RelayRegistry.trusted`, same order). Since
/// 2026-12-01 the three onions run on one host. Compile time, never fetched:
/// changing it ships with a release (RelayRegistry.swift header).
pub fn trusted_relays() -> Vec<RelayDescriptor> {
    [
        ("Relay Germany 1", "pizzini2rblrswjmq7axintrq55lhnqwudf7vawckrt3toqps26vxxyd.onion"),
        ("Relay Germany 2", "pizzini3gqotemflwi3i5sq73bqntk4thllpmfu6fmnbezlprsy5wmid.onion"),
        ("Relay Germany 3", "pizzini4cape4upnom4xbaugbyewdlcey5wnczcnxwuwibd3butsuyad.onion"),
    ]
    .iter()
    .map(|(l, h)| RelayDescriptor::new(l, h, DEFAULT_RELAY_PORT).with_pq_keys(bundled_pq_keys(h)))
    .collect()
}

/// `OnionHost.canonical`: `<56 chars of [a-z2-7]>.onion`, ASCII only (printable,
/// no space), exactly one dot, case insensitive on input and lowercase on
/// output. Everything else is `None`, and `None` means "not safe to dial".
///
/// Swift also requires `raw == NFKC(raw)`. Every input that is not already
/// ASCII fails the ASCII rule that follows, and for ASCII input NFKC is the
/// identity, so the ASCII check alone is equivalent.
pub fn canonical_onion(raw: &str) -> Option<String> {
    if !raw.is_ascii() {
        return None;
    }
    let lowered = raw.to_ascii_lowercase();
    if lowered.bytes().any(|b| !(0x21..=0x7E).contains(&b)) {
        return None;
    }
    let mut parts = lowered.split('.');
    let label = parts.next()?;
    let tld = parts.next()?;
    if parts.next().is_some() || tld != "onion" || label.len() != 56 {
        return None;
    }
    if !label.bytes().all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b)) {
        return None;
    }
    Some(lowered)
}

/// `RelayClient.deliveryTokenNamespace` (PROTOCOL 8.4):
/// `"pizzini.relay-target.v2" || u32_be(len(host)) || host || u16_be(port)`,
/// `host` canonical when it is an onion, else lowercased.
pub fn delivery_token_namespace(host: &str, port: u16) -> Vec<u8> {
    let canonical = canonical_onion(host).unwrap_or_else(|| host.to_lowercase());
    let hb = canonical.as_bytes();
    let mut out = b"pizzini.relay-target.v2".to_vec();
    out.extend_from_slice(&(hb.len() as u32).to_be_bytes());
    out.extend_from_slice(hb);
    out.extend_from_slice(&port.to_be_bytes());
    out
}

// ---------------------------------------------------------------------
// Fanout verdict (RelayClient.swift, "Per-relay fanout verdict (D3)")
// ---------------------------------------------------------------------

/// What one relay did with one frame. `Ack` means the relay accepted the
/// bytes on the wire (the socket write completed), nothing more: the relay
/// never answers (PROTOCOL 7.12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayOutcome {
    Ack,
    Nack { reason: String },
    Timeout,
    NetworkError { reason: String },
    NotAttempted,
}

/// Aggregate over a fanout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendVerdict {
    Delivered,
    /// Retry is meaningful; the hint is `retryAfter` of Swift (30 s).
    Pending { retry_after: Duration },
    Failed { reason: String },
}

/// `relayFanoutVerdict`: at least one `Ack` is `Delivered`; none but at least
/// one `Timeout`, `NetworkError` or `NotAttempted` is `Pending(30 s)`; only
/// `Nack`s is `Failed`; no outcome at all is `Failed("empty fanout (no relays
/// attempted)")`.
pub fn relay_fanout_verdict(outcomes: &[RelayOutcome]) -> SendVerdict {
    if outcomes.is_empty() {
        return SendVerdict::Failed { reason: "empty fanout (no relays attempted)".to_string() };
    }
    if outcomes.contains(&RelayOutcome::Ack) {
        return SendVerdict::Delivered;
    }
    let retryable = outcomes.iter().any(|o| {
        matches!(o, RelayOutcome::Timeout | RelayOutcome::NetworkError { .. } | RelayOutcome::NotAttempted)
    });
    if retryable {
        return SendVerdict::Pending { retry_after: Duration::from_secs(30) };
    }
    let reasons: Vec<&str> = outcomes
        .iter()
        .filter_map(|o| match o {
            RelayOutcome::Nack { reason } => Some(reason.as_str()),
            _ => None,
        })
        .collect();
    let joined = if reasons.is_empty() { "all relays refused".to_string() } else { reasons.join("; ") };
    SendVerdict::Failed { reason: joined }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONION: &str = "pizzini2rblrswjmq7axintrq55lhnqwudf7vawckrt3toqps26vxxyd.onion";

    #[test]
    fn onion_rules() {
        assert_eq!(canonical_onion(ONION).as_deref(), Some(ONION));
        assert_eq!(canonical_onion(&ONION.to_uppercase()).as_deref(), Some(ONION));
        for bad in [
            "example.com",
            "",
            " ",
            "evil.com.onion",
            "a.b.onion",
            &format!("{}.onion", "a".repeat(55)),
            &format!("{}.onion", "a".repeat(57)),
            &format!("{}.onion", "1".repeat(56)),
            &format!("{}.onion", "a".repeat(16)),
            &format!("{ONION} "),
            &format!("{}\u{3002}onion", "a".repeat(56)),
            // KELVIN SIGN lowercases to ASCII k; it must still be refused.
            &format!("{}\u{212A}.onion", "a".repeat(55)),
        ] {
            assert_eq!(canonical_onion(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn trusted_fleet_is_valid_onions() {
        let f = trusted_relays();
        assert_eq!(f.len(), 3);
        for r in &f {
            assert_eq!(canonical_onion(&r.host).as_deref(), Some(r.host.as_str()));
            assert_eq!(r.port, 7777);
        }
    }

    #[test]
    fn verdict_truth_table() {
        use RelayOutcome::*;
        assert_eq!(relay_fanout_verdict(&[]), SendVerdict::Failed { reason: "empty fanout (no relays attempted)".into() });
        assert_eq!(relay_fanout_verdict(&[Timeout, Ack]), SendVerdict::Delivered);
        assert_eq!(
            relay_fanout_verdict(&[Nack { reason: "x".into() }, NotAttempted]),
            SendVerdict::Pending { retry_after: Duration::from_secs(30) }
        );
        assert_eq!(
            relay_fanout_verdict(&[Nack { reason: "a".into() }, Nack { reason: "b".into() }]),
            SendVerdict::Failed { reason: "a; b".into() }
        );
    }
}
