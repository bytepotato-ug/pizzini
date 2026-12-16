//! The label of the peer a connection comes from, used to count failed handshakes per source (PROTOCOL 21.3).
//!
//! One address of a local network must not be able to use up the whole budget of failed handshakes, so the new phone counts per
//! source. A source is an IPv4 address, or the first 64 bits of an IPv6 address (a device owns a whole /64 and can pick any
//! address in it, so the full address would be no limit at all). The label has the same spelling on every platform.

use std::net::IpAddr;

/// The counting key for a peer address as the platform's socket reports it (no port). Brackets and an interface suffix
/// (`fe80::1%en0`) are ignored, an IPv4 address inside an IPv6 one (`::ffff:10.0.0.7`) counts as the IPv4 address. `None` when the
/// text is not an IP address.
pub fn source_label(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches('[').trim_end_matches(']');
    let without_zone = trimmed.split('%').next().unwrap_or(trimmed);
    match without_zone.parse::<IpAddr>().ok()? {
        IpAddr::V4(a) => Some(a.to_string()),
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(v4) => Some(v4.to_string()),
            None => {
                let s = a.segments();
                Some(format!("{:x}:{:x}:{:x}:{:x}", s[0], s[1], s[2], s[3]))
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::source_label;

    #[test]
    fn labels_follow_the_agreed_spelling() {
        assert_eq!(source_label("10.0.0.7").as_deref(), Some("10.0.0.7"));
        assert_eq!(source_label("192.168.178.22").as_deref(), Some("192.168.178.22"));
        assert_eq!(source_label("fe80::1234:5678:9abc:def0").as_deref(), Some("fe80:0:0:0"));
        assert_eq!(source_label("fe80::1%en0").as_deref(), Some("fe80:0:0:0"));
        assert_eq!(source_label("[2001:db8:1:2:aaaa:bbbb:cccc:dddd]").as_deref(), Some("2001:db8:1:2"));
        assert_eq!(source_label("::ffff:10.0.0.7").as_deref(), Some("10.0.0.7"));
        assert_eq!(source_label("fd00:0:0:5::9").as_deref(), Some("fd00:0:0:5"));
        assert_eq!(source_label("not an address"), None);
        assert_eq!(source_label(""), None);
    }

    #[test]
    fn addresses_of_one_prefix_share_a_label() {
        assert_eq!(source_label("2001:db8:1:2::1"), source_label("2001:db8:1:2:ffff:ffff:ffff:ffff"));
        assert_ne!(source_label("2001:db8:1:2::1"), source_label("2001:db8:1:3::1"));
    }
}
