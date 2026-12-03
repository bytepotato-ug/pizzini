//! Contact card codec (PROTOCOL 4), a port of `ContactCard.validate` and `ContactCard.encoded` in
//! `pizzini/pizzini/ContactCard.swift` (the QR drawing stays per platform). The checks run in the same
//! order as Swift, so the same input gives the same refusal.
//!
//! One deliberate difference of form, none of decision: Swift tells "NFKC changed the text" (line 109)
//! from "a scalar outside 0x20..=0x7E" (line 117) apart. Printable ASCII is NFKC stable, so both are
//! exactly "contains something that is not printable ASCII"; Rust reports `NotPrintableAscii` for both
//! without carrying a normalization table. `tests/client_vectors.rs` accepts either Swift reason there.

/// 4 KiB bound on the input (ContactCard.swift:84).
pub const MAX_INPUT_BYTES: usize = 4096;
const PREFIX: &str = "pizzini1://"; // :123

/// Scalars Swift's `trimmingCharacters(in: .whitespacesAndNewlines)` takes off: Unicode White_Space plus U+200B ZERO WIDTH SPACE
/// (Foundation's set is wider than Rust's `trim`; the golden vector `card_trim_set` is the whole set as Swift reports it).
pub const TRIM_RANGES: &[(u32, u32)] = &[
    (0x9, 0xD),
    (0x20, 0x20),
    (0x85, 0x85),
    (0xA0, 0xA0),
    (0x1680, 0x1680),
    (0x2000, 0x200B),
    (0x2028, 0x2029),
    (0x202F, 0x202F),
    (0x205F, 0x205F),
    (0x3000, 0x3000),
];

pub fn is_trim_char(c: char) -> bool {
    let v = c as u32;
    TRIM_RANGES.iter().any(|&(lo, hi)| v >= lo && v <= hi)
}

/// Swift `trimmingCharacters(in: .whitespacesAndNewlines)`.
pub fn swift_trim(s: &str) -> &str {
    s.trim_matches(is_trim_char)
}
pub const IDENTITY_LEN: usize = 33;
pub const LIST_FP_LEN: usize = 16;
/// The post-quantum fingerprint `F` of a card (`?q=`, 64 hex digits, docs/PROTOCOL.md 4.1 and 11.11).
pub const PQ_FP_LEN: usize = 32;
/// Port of the card the app emits (ChatStore.relayPort, ChatStore.swift:278 `myCard`).
pub const DEFAULT_PORT: u16 = 7777;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CardError {
    /// More than 4096 UTF-8 bytes (ContactCard.swift:84).
    TooLong,
    /// Empty after trimming (:93).
    Empty,
    /// A character outside 0x20..=0x7E (also covers the NFKC check, :109 and :117).
    NotPrintableAscii,
    /// Does not start with `pizzini1://` (:127).
    BadScheme,
    /// No `@` (:135).
    MissingAt,
    /// A second `@` (:138).
    TooManyAt,
    /// No `:port` suffix (:144).
    MissingPort,
    /// `?` not followed by `l=` and 32 hex digits (:158).
    BadListKey,
    /// `q=` not followed by 64 hex digits, or a query that is neither `l=` nor `q=`, or one of them twice.
    BadPqFingerprint,
    /// A `:` inside the host (:162).
    ColonInHost,
    /// Identity not 66 characters long (:166).
    WrongLength(usize),
    /// A non hex character in the identity (:172).
    NonHex,
    /// All 33 bytes zero (:187).
    AllZero,
    /// All 33 bytes the same (:190).
    NoEntropy,
    /// First byte not 0x05 (:201).
    BadKeyType,
    /// Port missing, not a number, or 0 (:206).
    BadPort,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactCard {
    pub peer_id: [u8; IDENTITY_LEN],
    pub host: String,
    pub port: u16,
    /// 16 bytes, or `None` for a card from an app without a device list key, or the "card for older apps".
    pub list_fingerprint: Option<[u8; LIST_FP_LEN]>,
    /// 32 bytes, or `None` for a card from an app without a post-quantum identity, or the "card for older apps".
    pub pq_fingerprint: Option<[u8; PQ_FP_LEN]>,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Strict hex: only `0-9a-fA-F`. Swift's `UInt8(_:radix:)` also accepts a leading `+` per pair, which let
/// `+5` through as a digit pair; Swift was fixed to this rule (ContactCard.swift `hexData`, `validate`).
fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

fn parse_query(query: &str) -> Result<(Option<[u8; LIST_FP_LEN]>, Option<[u8; PQ_FP_LEN]>), ()> {
    let parts: Vec<&str> = query.split('&').collect();
    let list = |p: &str| -> Result<[u8; LIST_FP_LEN], ()> {
        let b = p.strip_prefix("l=").filter(|v| v.len() == 32).and_then(unhex).ok_or(())?;
        <[u8; LIST_FP_LEN]>::try_from(b.as_slice()).map_err(|_| ())
    };
    let pq = |p: &str| -> Result<[u8; PQ_FP_LEN], ()> {
        let b = p.strip_prefix("q=").filter(|v| v.len() == 64).and_then(unhex).ok_or(())?;
        <[u8; PQ_FP_LEN]>::try_from(b.as_slice()).map_err(|_| ())
    };
    match parts.as_slice() {
        [one] if one.starts_with("q=") => Ok((None, Some(pq(one)?))),
        [one] => Ok((Some(list(one)?), None)),
        [first, second] => Ok((Some(list(first)?), Some(pq(second)?))),
        _ => Err(()),
    }
}

impl ContactCard {
    /// The card this app shows: empty host (a card must not pin a stranger to a custom relay, ChatStore.swift:262-277),
    /// port 7777, the list key fingerprint unless the user chose "card for older apps" (ContentView.swift:811-816).
    pub fn own(identity: [u8; IDENTITY_LEN], list_fingerprint: Option<[u8; LIST_FP_LEN]>) -> Self {
        Self { peer_id: identity, host: String::new(), port: DEFAULT_PORT, list_fingerprint, pq_fingerprint: None }
    }

    /// The same card with the post-quantum fingerprint.
    pub fn with_pq(mut self, pq_fingerprint: Option<[u8; PQ_FP_LEN]>) -> Self {
        self.pq_fingerprint = pq_fingerprint;
        self
    }

    /// The same card without `?l=`, which an app older than the field can still read (PROTOCOL 4.1).
    pub fn for_older_apps(&self) -> Self {
        Self { list_fingerprint: None, pq_fingerprint: None, ..self.clone() }
    }

    /// `pizzini1://<66 hex>@<host>:<port>[?l=<32 hex>]`, lowercase (ContactCard.swift:28-32).
    pub fn encode(&self) -> String {
        let mut parts = Vec::new();
        if let Some(f) = self.list_fingerprint {
            parts.push(format!("l={}", hex(&f)));
        }
        if let Some(f) = self.pq_fingerprint {
            parts.push(format!("q={}", hex(&f)));
        }
        let query = if parts.is_empty() { String::new() } else { format!("?{}", parts.join("&")) };
        format!("{PREFIX}{}@{}:{}{}", hex(&self.peer_id), self.host, self.port, query)
    }

    /// `4 hex bytes + "…" + last 2 bytes` (ContactCard.swift:34-38).
    pub fn fingerprint_short(&self) -> String {
        format!("{}…{}", hex(&self.peer_id[..4]), hex(&self.peer_id[IDENTITY_LEN - 2..]))
    }

    /// Best effort parse (`ContactCard.decode`).
    pub fn decode(s: &str) -> Option<Self> {
        Self::validate(s).ok()
    }

    /// The strict parser, in the order of `ContactCard.validate` (ContactCard.swift:83-205).
    pub fn validate(raw: &str) -> Result<Self, CardError> {
        if raw.len() > MAX_INPUT_BYTES {
            return Err(CardError::TooLong);
        }
        let trimmed = swift_trim(raw);
        if trimmed.is_empty() {
            return Err(CardError::Empty);
        }
        if trimmed.chars().any(|c| !(0x20..=0x7E).contains(&(c as u32))) {
            return Err(CardError::NotPrintableAscii);
        }
        let body = trimmed.strip_prefix(PREFIX).ok_or(CardError::BadScheme)?;
        let at = body.find('@').ok_or(CardError::MissingAt)?;
        if body[at + 1..].contains('@') {
            return Err(CardError::TooManyAt);
        }
        let hex_part = &body[..at];
        let host_port = &body[at + 1..];
        let colon = host_port.rfind(':').ok_or(CardError::MissingPort)?;
        let host = &host_port[..colon];
        let mut port_str = &host_port[colon + 1..];
        let mut list_fingerprint = None;
        let mut pq_fingerprint = None;
        if let Some(q) = port_str.find('?') {
            let query = &port_str[q + 1..];
            port_str = &port_str[..q];
            // `l=<32 hex>`, `q=<64 hex>` or `l=<32 hex>&q=<64 hex>`, nothing else (an app older than `q` refuses any card with a
            // query it does not know, which is what the profile switch is for). A refusal names the post-quantum field only if the
            // query has one, so every card an older app refused keeps the reason it had.
            let result = parse_query(query);
            let (l, q) = result.map_err(|_| {
                if query.split('&').any(|p| p.starts_with("q=")) { CardError::BadPqFingerprint } else { CardError::BadListKey }
            })?;
            list_fingerprint = l;
            pq_fingerprint = q;
        }
        if host.contains(':') {
            return Err(CardError::ColonInHost);
        }
        if hex_part.len() != 2 * IDENTITY_LEN {
            return Err(CardError::WrongLength(hex_part.len()));
        }
        let bytes = unhex(hex_part).ok_or(CardError::NonHex)?;
        if bytes.iter().all(|&b| b == 0) {
            return Err(CardError::AllZero);
        }
        if bytes.iter().all(|&b| b == bytes[0]) {
            return Err(CardError::NoEntropy);
        }
        if bytes[0] != 0x05 {
            return Err(CardError::BadKeyType);
        }
        let port = port_str.parse::<u16>().ok().filter(|p| *p > 0).ok_or(CardError::BadPort)?;
        Ok(Self { peer_id: bytes.try_into().map_err(|_| CardError::NonHex)?, host: host.to_string(), port, list_fingerprint, pq_fingerprint })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id() -> String {
        format!("05{}", "ab".repeat(32))
    }

    #[test]
    fn round_trip_and_older_variant() {
        let mut peer = [0xab; 33];
        peer[0] = 5;
        let c = ContactCard::own(peer, Some([7; 16]));
        let s = c.encode();
        assert_eq!(s, format!("pizzini1://{}@:7777?l={}", id(), "07".repeat(16)));
        assert_eq!(ContactCard::validate(&s).unwrap(), c);
        let old = c.for_older_apps().encode();
        assert!(!old.contains("?l="));
        assert_eq!(ContactCard::validate(&old).unwrap().list_fingerprint, None);
    }

    #[test]
    fn the_post_quantum_fingerprint_rides_behind_the_list_key_and_alone_and_only_in_that_form() {
        let mut peer = [0xab; 33];
        peer[0] = 5;
        let c = ContactCard::own(peer, Some([7; 16])).with_pq(Some([9; 32]));
        let s = c.encode();
        assert_eq!(s, format!("pizzini1://{}@:7777?l={}&q={}", id(), "07".repeat(16), "09".repeat(32)));
        assert_eq!(ContactCard::validate(&s).unwrap(), c);
        assert_eq!(c.for_older_apps().encode(), format!("pizzini1://{}@:7777", id()));
        let only_q = ContactCard::own(peer, None).with_pq(Some([9; 32]));
        assert_eq!(ContactCard::validate(&only_q.encode()).unwrap(), only_q);
        let base = format!("pizzini1://{}@:7777", id());
        for bad in [
            format!("{base}?q={}", "09".repeat(31)),
            format!("{base}?q={}&l={}", "09".repeat(32), "07".repeat(16)),
            format!("{base}?l={}&q={}&q={}", "07".repeat(16), "09".repeat(32), "09".repeat(32)),
            format!("{base}?l={}&x=1", "07".repeat(16)),
            format!("{base}?l={}&", "07".repeat(16)),
            format!("{base}?q=+9{}", "09".repeat(31)),
        ] {
            assert!(ContactCard::validate(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn plus_sign_pairs_are_refused() {
        let s = format!("pizzini1://05+a{}@:7777", "cd".repeat(31));
        assert_eq!(ContactCard::validate(&s), Err(CardError::NonHex));
        let s = format!("pizzini1://{}@:7777?l=+a{}", id(), "ab".repeat(15));
        assert_eq!(ContactCard::validate(&s), Err(CardError::BadListKey));
    }
}
