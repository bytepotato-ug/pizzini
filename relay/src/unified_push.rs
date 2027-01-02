//! UnifiedPush wake-ups for Android (and any other client without APNs).
//!
//! A UnifiedPush endpoint is an HTTPS URL that the user's distributor app
//! (ntfy, NextPush, ...) hands to the Pizzini app. The client registers it with
//! REGISTER_PUSH (kind 3, docs/PROTOCOL.md 7.10a); when an offline recipient
//! gets a message, the relay POSTs a fixed, content-free body to that URL and
//! the distributor wakes the app, which then fetches the real ciphertext over
//! the relay exactly as after an APNs wake-up.
//!
//! The URL is chosen by a client, so this module is an SSRF boundary. The
//! rules, all enforced here and pinned by the tests at the bottom:
//!
//!   * `https` only, port 443 only, no credentials, no fragment, ASCII only,
//!     at most `MAX_ENDPOINT_BYTES` before and after URL normalisation.
//!   * The operator may restrict the endpoints to a list of host names
//!     (`PIZZINI_RELAY_UNIFIED_PUSH_HOSTS`, off by default): then the host has
//!     to equal one of them, subdomains and IP literals do not count.
//!   * The host must be a public DNS name with at least one dot, or a public
//!     IP literal. `localhost`, `*.localhost`, `*.local`, `*.internal` and
//!     similar are refused by name (belt), and every address the name
//!     resolves to is checked (braces).
//!   * The check is on the ADDRESS that the connection uses. The name is
//!     resolved here, every returned address must be public (one private
//!     answer refuses the whole name), and the HTTP client is pinned to
//!     exactly those addresses (`resolve_to_addrs`). The client never resolves
//!     the name itself, so a DNS answer that changes between check and connect
//!     (rebinding) cannot reach a different address. TLS still validates the
//!     certificate against the host name.
//!   * Refused ranges (IPv4): 0/8, 10/8, 100.64/10 (CGNAT), 127/8, 169.254/16
//!     (link local, cloud metadata), 172.16/12, 192.0.0/24, 192.0.2/24,
//!     192.168/16, 198.18/15, 198.51.100/24, 203.0.113/24, 224/4 (multicast),
//!     240/4 (reserved, broadcast). IPv6 is accepted only inside 2000::/3 and
//!     then minus 2001::/23 (Teredo, benchmarking, ORCHID), 2001:db8::/32,
//!     2002::/16 (6to4), 3fff::/20; every IPv4-mapped (::ffff:a.b.c.d) address
//!     is judged by its IPv4 rules; ::/96, 64:ff9b::/96 (NAT64), fc00::/7,
//!     fe80::/10, fec0::/10 and ff00::/8 are outside 2000::/3 and refused.
//!   * No redirects, no proxy from the environment, no connection reuse, the
//!     response body is never read (so it is capped at zero bytes), short
//!     timeouts, bounded concurrency, a per host rate limit, and the URL is
//!     never logged.
//!
//! What the push provider learns: the relay host's IP address, the time of the
//! wake-up and the endpoint it already knows. The request carries no sender,
//! no recipient id, no size, no count and no user agent; the body is the same
//! constant for everybody.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use reqwest::{redirect, Url};
use tokio::sync::Semaphore;

/// Longest endpoint URL the relay accepts, in bytes, before and after
/// normalisation.
pub const MAX_ENDPOINT_BYTES: usize = 512;
/// Shortest plausible endpoint (`https://a.bc`).
pub const MIN_ENDPOINT_BYTES: usize = 12;

/// The only body ever sent. Identical for every recipient.
const WAKEUP_BODY: &[u8] = b"wake";
/// `TTL` header (seconds): how long the distributor may hold an undelivered
/// wake-up. Same 5 minutes as `apns-expiration`; it must stay far below the
/// relay's offline-queue TTL so a wake-up cannot outlive its message.
const WAKEUP_TTL_SECS: &str = "300";

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(8);
const DNS_TIMEOUT: Duration = Duration::from_secs(5);
/// Pauses before the second and third attempt. A transient failure is a
/// network error, a timeout, 429 or a 5xx answer.
const RETRY_DELAYS: [Duration; 2] = [Duration::from_secs(2), Duration::from_secs(8)];
/// HTTP attempts in flight at once, across all recipients. Wake-ups beyond
/// this wait for a slot (each attempt is bounded by `REQUEST_TIMEOUT`).
const MAX_CONCURRENT_ATTEMPTS: usize = 64;
/// Of those, at most this many to one host, so that a slow distributor cannot
/// hold up the wake-ups to all others.
const MAX_CONCURRENT_PER_HOST: usize = 32;
/// The longest an attempt waits for a slot of its host.
const HOST_SLOT_WAIT: Duration = Duration::from_secs(10);
/// Wake-ups per destination host and minute. A public distributor such as
/// ntfy.sh legitimately receives many; the cap only stops the relay from being
/// used as a hammer against one host.
const HOST_WAKEUPS_PER_MINUTE: u32 = 1200;
const HOST_WINDOW: Duration = Duration::from_secs(60);
/// Distinct hosts tracked by the rate limiter.
const MAX_TRACKED_HOSTS: usize = 4096;

// ---------------------------------------------------------------------
// Endpoint validation
// ---------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndpointError {
    Length,
    NotAscii,
    Parse,
    Scheme,
    Credentials,
    Fragment,
    NoHost,
    Port,
    Host(&'static str),
    Address,
    NotListed,
}

impl std::fmt::Display for EndpointError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Length => f.write_str("endpoint length out of range"),
            Self::NotAscii => f.write_str("endpoint has bytes outside printable ASCII"),
            Self::Parse => f.write_str("endpoint is not a URL"),
            Self::Scheme => f.write_str("endpoint is not https"),
            Self::Credentials => f.write_str("endpoint carries credentials"),
            Self::Fragment => f.write_str("endpoint carries a fragment"),
            Self::NoHost => f.write_str("endpoint has no host"),
            Self::Port => f.write_str("endpoint port is not allowed"),
            Self::Host(why) => write!(f, "endpoint host refused: {why}"),
            Self::Address => f.write_str("endpoint address is not public"),
            Self::NotListed => f.write_str("endpoint host is not on the allowed list"),
        }
    }
}

/// What the guard allows. The production guard can only be narrowed, to a list
/// of hosts; tests may relax it (see `Policy::for_tests`). The relaxation cannot be constructed in a normal
/// build, so no configuration or frame can turn the guard off.
#[derive(Debug, Clone)]
pub struct Policy {
    port: u16,
    /// Test only: accept loopback and name shapes the production guard refuses.
    relaxed: bool,
    /// Lowercase host names without a trailing dot; `None`: any public host.
    hosts: Option<Arc<Vec<String>>>,
}

impl Policy {
    pub const fn production() -> Policy {
        Policy { port: 443, relaxed: false, hosts: None }
    }

    #[cfg(test)]
    pub fn for_tests(port: u16) -> Policy {
        Policy { port, relaxed: true, hosts: None }
    }

    pub fn restricted_to(mut self, hosts: Option<Vec<String>>) -> Policy {
        self.hosts = hosts.map(Arc::new);
        self
    }

    fn lists(&self, host: &EndpointHost) -> bool {
        let Some(hosts) = &self.hosts else { return true };
        match host {
            EndpointHost::Domain(d) => {
                let d = d.trim_end_matches('.');
                hosts.iter().any(|h| h == d)
            }
            EndpointHost::Ip(_) => false,
        }
    }
}

/// `PIZZINI_RELAY_UNIFIED_PUSH_HOSTS`: a comma separated list of public DNS
/// names. Anything else in it, or nothing at all, is an error, so that a typo
/// cannot silently widen or empty the list.
pub fn parse_allowed_hosts(value: &str) -> Result<Vec<String>, String> {
    value
        .split(',')
        .map(|entry| {
            let host = entry.trim().trim_end_matches('.').to_ascii_lowercase();
            let name = host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
                // A last label of digits only is an IPv4 address in some spelling.
                && host.rsplit('.').next().is_some_and(|l| l.bytes().any(|b| b.is_ascii_alphabetic()) && !l.starts_with("0x"));
            if name && domain_is_public_shape(&host).is_ok() {
                Ok(host)
            } else {
                Err(format!("{entry:?} is not a public host name"))
            }
        })
        .collect()
}

/// Address filter. `true` means the address may be connected to.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => is_public_v4(a),
        IpAddr::V6(a) => is_public_v6(a),
    }
}

fn is_public_v4(a: Ipv4Addr) -> bool {
    let [o0, o1, o2, _] = a.octets();
    let refused = o0 == 0
        || o0 == 10
        || (o0 == 100 && (o1 & 0xC0) == 64)
        || o0 == 127
        || (o0 == 169 && o1 == 254)
        || (o0 == 172 && (o1 & 0xF0) == 16)
        || (o0 == 192 && o1 == 0 && o2 == 0)
        || (o0 == 192 && o1 == 0 && o2 == 2)
        || (o0 == 192 && o1 == 168)
        || (o0 == 198 && (o1 & 0xFE) == 18)
        || (o0 == 198 && o1 == 51 && o2 == 100)
        || (o0 == 203 && o1 == 0 && o2 == 113)
        || o0 >= 224;
    !refused
}

fn is_public_v6(a: Ipv6Addr) -> bool {
    // IPv4-mapped: the connection goes to the embedded IPv4 address.
    if let Some(v4) = a.to_ipv4_mapped() {
        return is_public_v4(v4);
    }
    let s = a.segments();
    // Only global unicast 2000::/3 is accepted. This alone excludes ::/96
    // (unspecified, loopback, IPv4-compatible), 64:ff9b::/96 (NAT64), fc00::/7,
    // fe80::/10, fec0::/10 and ff00::/8.
    if (s[0] & 0xE000) != 0x2000 {
        return false;
    }
    let refused = (s[0] == 0x2001 && (s[1] < 0x0200 || s[1] == 0x0db8)) // 2001::/23, documentation
        || s[0] == 0x2002                                               // 6to4
        || (s[0] == 0x3fff && s[1] < 0x1000);                           // 3fff::/20
    !refused
}

/// Name shapes that never name a public host. This is a first filter only;
/// the address check after resolution is the one that protects.
fn domain_is_public_shape(host: &str) -> Result<(), &'static str> {
    let h = host.trim_end_matches('.');
    if h.is_empty() || h.len() > 253 {
        return Err("empty or too long");
    }
    if !h.contains('.') {
        return Err("single label");
    }
    for suffix in [".localhost", ".local", ".internal", ".localdomain", ".home.arpa", ".lan", ".test", ".invalid", ".example"] {
        if h.ends_with(suffix) {
            return Err("reserved suffix");
        }
    }
    if h == "localhost" {
        return Err("localhost");
    }
    Ok(())
}

/// The host part of a checked endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndpointHost {
    Domain(String),
    Ip(IpAddr),
}

/// Validate and normalise an endpoint URL as sent by a client. On success the
/// returned URL's string form is what the relay stores and later POSTs to.
pub fn validate_endpoint(raw: &str, policy: &Policy) -> Result<(Url, EndpointHost), EndpointError> {
    if raw.len() < MIN_ENDPOINT_BYTES || raw.len() > MAX_ENDPOINT_BYTES {
        return Err(EndpointError::Length);
    }
    // `Url::parse` silently strips tabs and newlines and trims spaces; refuse
    // anything that is not printable ASCII before it gets the chance.
    if !raw.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(EndpointError::NotAscii);
    }
    let url = Url::parse(raw).map_err(|_| EndpointError::Parse)?;
    if url.scheme() != "https" {
        return Err(EndpointError::Scheme);
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(EndpointError::Credentials);
    }
    if url.fragment().is_some() {
        return Err(EndpointError::Fragment);
    }
    // `port()` is None for the default port 443 (an explicit `:443` is
    // normalised away).
    match url.port() {
        None if policy.port == 443 => {}
        Some(p) if p == policy.port => {}
        _ => return Err(EndpointError::Port),
    }
    if url.as_str().len() > MAX_ENDPOINT_BYTES {
        return Err(EndpointError::Length);
    }
    // `host_str` is the normalised host: lowercase punycode for a name, dotted
    // decimal for any IPv4 spelling (hex, octal, decimal and short forms are
    // already folded by the parser), `[...]` for IPv6.
    let host_str = url.host_str().ok_or(EndpointError::NoHost)?;
    let host = if let Some(inner) = host_str.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        let a: Ipv6Addr = inner.parse().map_err(|_| EndpointError::Parse)?;
        if !policy.relaxed && !is_public_ip(IpAddr::V6(a)) {
            return Err(EndpointError::Address);
        }
        EndpointHost::Ip(IpAddr::V6(a))
    } else if let Ok(a) = host_str.parse::<Ipv4Addr>() {
        if !policy.relaxed && !is_public_v4(a) {
            return Err(EndpointError::Address);
        }
        EndpointHost::Ip(IpAddr::V4(a))
    } else {
        if !policy.relaxed {
            domain_is_public_shape(host_str).map_err(EndpointError::Host)?;
        }
        EndpointHost::Domain(host_str.to_string())
    };
    if !policy.lists(&host) {
        return Err(EndpointError::NotListed);
    }
    Ok((url, host))
}

/// Keep only the answer if EVERY resolved address is public. One private
/// address in a mixed answer refuses the name: an attacker-run DNS server can
/// otherwise hide a private address among public ones and hope for the wrong
/// pick. Returns the addresses to pin, with the port forced to the policy port.
pub fn filter_resolved(addrs: &[IpAddr], policy: &Policy) -> Result<Vec<SocketAddr>, EndpointError> {
    if addrs.is_empty() {
        return Err(EndpointError::Address);
    }
    if !policy.relaxed && addrs.iter().any(|ip| !is_public_ip(*ip)) {
        return Err(EndpointError::Address);
    }
    Ok(addrs.iter().map(|ip| SocketAddr::new(*ip, policy.port)).collect())
}

// ---------------------------------------------------------------------
// Sender
// ---------------------------------------------------------------------

/// Result of one wake-up (after the retries).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WakeOutcome {
    Delivered,
    /// The distributor says the endpoint does not exist any more (404, 410).
    /// The caller drops the registration.
    Gone,
    /// The guard refused the destination (for example it resolves to a private
    /// address). The registration is kept; nothing was sent.
    Refused(String),
    Failed(String),
}

enum Attempt {
    Delivered,
    Gone,
    Refused(String),
    Permanent(String),
    Transient(String),
}

#[derive(Default)]
struct HostLimiter {
    hosts: HashMap<String, (Instant, u32)>,
}

impl HostLimiter {
    fn admit(&mut self, host: &str, now: Instant) -> bool {
        if self.hosts.len() >= MAX_TRACKED_HOSTS && !self.hosts.contains_key(host) {
            self.hosts.retain(|_, (start, _)| now.duration_since(*start) < HOST_WINDOW);
            if self.hosts.len() >= MAX_TRACKED_HOSTS {
                return false;
            }
        }
        let e = self.hosts.entry(host.to_string()).or_insert((now, 0));
        if now.duration_since(e.0) >= HOST_WINDOW {
            *e = (now, 0);
        }
        if e.1 >= HOST_WAKEUPS_PER_MINUTE {
            return false;
        }
        e.1 += 1;
        true
    }
}

pub struct UnifiedPushClient {
    policy: Policy,
    attempts: Arc<Semaphore>,
    limiter: std::sync::Mutex<HostLimiter>,
    host_slots: std::sync::Mutex<HashMap<String, Arc<Semaphore>>>,
    host_slot_wait: Duration,
    retry_delays: Vec<Duration>,
    #[cfg(test)]
    test_roots: Vec<reqwest::Certificate>,
}

impl UnifiedPushClient {
    pub fn new() -> UnifiedPushClient {
        UnifiedPushClient {
            policy: Policy::production(),
            attempts: Arc::new(Semaphore::new(MAX_CONCURRENT_ATTEMPTS)),
            limiter: std::sync::Mutex::new(HostLimiter::default()),
            host_slots: std::sync::Mutex::new(HashMap::new()),
            host_slot_wait: HOST_SLOT_WAIT,
            retry_delays: RETRY_DELAYS.to_vec(),
            #[cfg(test)]
            test_roots: Vec::new(),
        }
    }

    #[cfg(test)]
    pub fn for_tests(port: u16, root_pem: &[u8], retry_delays: Vec<Duration>) -> UnifiedPushClient {
        let mut c = UnifiedPushClient::new();
        c.policy = Policy::for_tests(port);
        c.test_roots = vec![reqwest::Certificate::from_pem(root_pem).expect("test CA")];
        c.retry_delays = retry_delays;
        c
    }

    /// Test only: drop the injected CA, leaving the public roots.
    #[cfg(test)]
    pub fn without_test_roots(mut self) -> UnifiedPushClient {
        self.test_roots.clear();
        self
    }

    /// Only endpoints on these hosts; `None` keeps any public host.
    pub fn restricted_to(mut self, hosts: Option<Vec<String>>) -> UnifiedPushClient {
        self.policy = self.policy.restricted_to(hosts);
        self
    }

    /// The slots of one host. Hosts nobody is using are forgotten when the
    /// table is full.
    fn slots_of(&self, host: &str) -> Arc<Semaphore> {
        let mut table = self.host_slots.lock().unwrap();
        if table.len() >= MAX_TRACKED_HOSTS && !table.contains_key(host) {
            table.retain(|_, s| Arc::strong_count(s) > 1);
        }
        table.entry(host.to_string()).or_insert_with(|| Arc::new(Semaphore::new(MAX_CONCURRENT_PER_HOST))).clone()
    }

    /// One slot of the host, then one of all: waiting for the host holds none
    /// of the shared slots.
    async fn slot(
        &self,
        host: &str,
    ) -> Option<(tokio::sync::OwnedSemaphorePermit, tokio::sync::OwnedSemaphorePermit)> {
        let of_host = tokio::time::timeout(self.host_slot_wait, self.slots_of(host).acquire_owned()).await.ok()?.ok()?;
        let of_all = self.attempts.clone().acquire_owned().await.ok()?;
        Some((of_host, of_all))
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Send one wake-up. Never reads a response body, never follows a
    /// redirect, never logs the URL.
    pub async fn send_wakeup(&self, endpoint: &str) -> WakeOutcome {
        let (url, host) = match validate_endpoint(endpoint, &self.policy) {
            Ok(v) => v,
            Err(e) => return WakeOutcome::Refused(e.to_string()),
        };
        let host_key = match &host {
            EndpointHost::Domain(d) => d.trim_end_matches('.').to_ascii_lowercase(),
            EndpointHost::Ip(ip) => ip.to_string(),
        };
        let admitted = self.limiter.lock().unwrap().admit(&host_key, Instant::now());
        if !admitted {
            return WakeOutcome::Failed("per host rate limit".into());
        }
        let mut last = String::new();
        for round in 0..=self.retry_delays.len() {
            if round > 0 {
                tokio::time::sleep(self.retry_delays[round - 1]).await;
            }
            // One slot per attempt, released before the next pause.
            let Some(_slot) = self.slot(&host_key).await else {
                last = "host busy".into();
                continue;
            };
            match self.attempt(&url, &host).await {
                Attempt::Delivered => return WakeOutcome::Delivered,
                Attempt::Gone => return WakeOutcome::Gone,
                Attempt::Refused(why) => return WakeOutcome::Refused(why),
                Attempt::Permanent(why) => return WakeOutcome::Failed(why),
                Attempt::Transient(why) => last = why,
            }
        }
        WakeOutcome::Failed(last)
    }

    async fn attempt(&self, url: &Url, host: &EndpointHost) -> Attempt {
        // Resolve here, check every answer, pin the client to the checked
        // addresses. For an IP literal there is nothing to resolve and the
        // address was checked in `validate_endpoint`.
        let pinned: Option<(String, Vec<SocketAddr>)> = match host {
            EndpointHost::Ip(_) => None,
            EndpointHost::Domain(d) => {
                let lookup = tokio::time::timeout(DNS_TIMEOUT, tokio::net::lookup_host((d.as_str(), self.policy.port))).await;
                let ips: Vec<IpAddr> = match lookup {
                    Ok(Ok(it)) => it.map(|sa| sa.ip()).collect(),
                    Ok(Err(_)) => return Attempt::Transient("dns failure".into()),
                    Err(_) => return Attempt::Transient("dns timeout".into()),
                };
                match filter_resolved(&ips, &self.policy) {
                    Ok(addrs) => Some((d.clone(), addrs)),
                    Err(e) => return Attempt::Refused(e.to_string()),
                }
            }
        };

        let mut builder = reqwest::Client::builder()
            .https_only(true)
            .redirect(redirect::Policy::none())
            .no_proxy()
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .pool_max_idle_per_host(0);
        if let Some((name, addrs)) = &pinned {
            builder = builder.resolve_to_addrs(name, addrs);
        }
        #[cfg(test)]
        for root in &self.test_roots {
            builder = builder.add_root_certificate(root.clone());
        }
        let client = match builder.build() {
            Ok(c) => c,
            Err(_) => return Attempt::Permanent("client build failed".into()),
        };
        let resp = client
            .post(url.clone())
            .header("TTL", WAKEUP_TTL_SECS)
            .header("Urgency", "high")
            .header("Content-Type", "application/octet-stream")
            .body(WAKEUP_BODY)
            .send()
            .await;
        match resp {
            // The response is dropped here without reading its body.
            Ok(r) => {
                let s = r.status().as_u16();
                match s {
                    200..=299 => Attempt::Delivered,
                    404 | 410 => Attempt::Gone,
                    429 | 500..=599 => Attempt::Transient(format!("status {s}")),
                    _ => Attempt::Permanent(format!("status {s}")),
                }
            }
            Err(e) if e.is_timeout() => Attempt::Transient("timeout".into()),
            Err(e) if e.is_redirect() => Attempt::Permanent("redirect refused".into()),
            Err(_) => Attempt::Transient("connection failure".into()),
        }
    }
}

// ---------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn address_table() {
        // (address, public?)
        let table: &[(&str, bool)] = &[
            // IPv4 public
            ("1.1.1.1", true),
            ("8.8.8.8", true),
            ("93.184.216.34", true),
            ("100.63.255.255", true),
            ("100.128.0.0", true),
            ("172.15.255.255", true),
            ("172.32.0.0", true),
            ("192.0.1.1", true),
            ("192.169.0.1", true),
            ("198.17.255.255", true),
            ("198.20.0.0", true),
            ("223.255.255.255", true),
            // IPv4 refused
            ("0.0.0.0", false),
            ("0.255.255.255", false),
            ("10.0.0.1", false),
            ("10.255.255.255", false),
            ("100.64.0.0", false),
            ("100.127.255.255", false),
            ("127.0.0.1", false),
            ("127.255.255.254", false),
            ("169.254.169.254", false),
            ("169.254.0.1", false),
            ("172.16.0.0", false),
            ("172.31.255.255", false),
            ("192.0.0.1", false),
            ("192.0.2.5", false),
            ("192.168.0.1", false),
            ("192.168.255.255", false),
            ("198.18.0.0", false),
            ("198.19.255.255", false),
            ("198.51.100.7", false),
            ("203.0.113.9", false),
            ("224.0.0.1", false),
            ("239.255.255.255", false),
            ("240.0.0.1", false),
            ("255.255.255.255", false),
            // IPv6 public
            ("2606:4700:4700::1111", true),
            ("2001:4860:4860::8888", true),
            ("2a00:1450:4001:81b::200e", true),
            ("2001:200::1", true),
            ("3ffe::1", true),
            // IPv6 refused
            ("::", false),
            ("::1", false),
            ("::2", false),
            ("::127.0.0.1", false),
            ("::10.0.0.1", false),
            ("64:ff9b::7f00:1", false),
            ("64:ff9b::808:808", false),
            ("100::1", false),
            ("fc00::1", false),
            ("fd12:3456:789a::1", false),
            ("fe80::1", false),
            ("febf::1", false),
            ("fec0::1", false),
            ("ff02::1", false),
            ("ff00::", false),
            ("2001::1", false),
            ("2001:1ff:ffff::1", false),
            ("2001:db8::1", false),
            ("2002:7f00:1::1", false),
            ("2002:808:808::1", false),
            ("3fff::1", false),
            ("3fff:fff:ffff::1", false),
            ("5f00::1", false),
            // IPv4-mapped IPv6 follows the IPv4 rules
            ("::ffff:127.0.0.1", false),
            ("::ffff:7f00:1", false),
            ("::ffff:10.1.2.3", false),
            ("::ffff:169.254.169.254", false),
            ("::ffff:192.168.1.1", false),
            ("::ffff:0.0.0.0", false),
            ("::ffff:1.1.1.1", true),
            ("::ffff:8.8.8.8", true),
        ];
        for (addr, public) in table {
            assert_eq!(is_public_ip(ip(addr)), *public, "{addr}");
        }
        assert!(table.len() >= 70);
    }

    #[test]
    fn endpoint_table() {
        let p = Policy::production();
        let ok = [
            "https://ntfy.sh/upAbCdEfGh1234?up=1",
            "https://ntfy.example.org/up/abcdef",
            "https://push.example.com:443/path",
            "HTTPS://Push.Example.COM/Path",
            "https://xn--bcher-kva.example.org/x",
            "https://1.1.1.1/x",
            "https://[2606:4700:4700::1111]/x",
            "https://up.example.com./x",
        ];
        for u in ok {
            assert!(validate_endpoint(u, &p).is_ok(), "should accept {u}: {:?}", validate_endpoint(u, &p).err());
        }
        let long = format!("https://example.com/{}", "a".repeat(600));
        let bad: Vec<(&str, EndpointError)> = vec![
            ("http://ntfy.sh/up", EndpointError::Scheme),
            ("ftp://ntfy.sh/up", EndpointError::Scheme),
            ("file:///etc/passwd", EndpointError::Scheme),
            ("//ntfy.sh/up", EndpointError::Parse),
            ("https://", EndpointError::Length),
            ("https://user@ntfy.sh/up", EndpointError::Credentials),
            ("https://user:pw@ntfy.sh/up", EndpointError::Credentials),
            ("https://ntfy.sh/up#frag", EndpointError::Fragment),
            ("https://ntfy.sh:8443/up", EndpointError::Port),
            ("https://ntfy.sh:80/up", EndpointError::Port),
            ("https://ntfy.sh:0/up", EndpointError::Port),
            ("https://localhost/up", EndpointError::Host("single label")),
            ("https://intranet/up", EndpointError::Host("single label")),
            ("https://foo.localhost/up", EndpointError::Host("reserved suffix")),
            ("https://printer.local/up", EndpointError::Host("reserved suffix")),
            ("https://db.internal/up", EndpointError::Host("reserved suffix")),
            ("https://127.0.0.1/up", EndpointError::Address),
            ("https://0x7f.1/up", EndpointError::Address),
            ("https://2130706433/up", EndpointError::Address),
            ("https://017700000001/up", EndpointError::Address),
            ("https://127.1/up", EndpointError::Address),
            ("https://%31%32%37.0.0.1/up", EndpointError::Address),
            ("https://10.0.0.1/up", EndpointError::Address),
            ("https://169.254.169.254/latest/meta-data", EndpointError::Address),
            ("https://100.64.1.1/up", EndpointError::Address),
            ("https://[::1]/up", EndpointError::Address),
            ("https://[::ffff:127.0.0.1]/up", EndpointError::Address),
            ("https://[::ffff:7f00:1]/up", EndpointError::Address),
            ("https://[fd00::1]/up", EndpointError::Address),
            ("https://[fe80::1]/up", EndpointError::Address),
            ("https://[2002:7f00:1::1]/up", EndpointError::Address),
            ("https://ntfy.sh/up\r\nHost: evil", EndpointError::NotAscii),
            ("https://ntfy.sh/up\tx", EndpointError::NotAscii),
            ("https://ntfy.sh/ up", EndpointError::NotAscii),
            ("https://ntfy.sh/\u{e4}", EndpointError::NotAscii),
            ("https://b\u{fc}cher.example/x", EndpointError::NotAscii),
            (long.as_str(), EndpointError::Length),
        ];
        for (u, want) in bad {
            assert_eq!(validate_endpoint(u, &p).err(), Some(want), "{u}");
        }
    }

    #[test]
    fn an_allow_list_names_whole_hosts_only() {
        let p = Policy::production().restricted_to(Some(vec!["ntfy.sh".into(), "push.example.org".into()]));
        for u in ["https://ntfy.sh/up", "https://NTFY.SH/up", "https://ntfy.sh./up", "https://ntfy.sh:443/up", "https://push.example.org/x"] {
            assert!(validate_endpoint(u, &p).is_ok(), "{u}");
        }
        for u in [
            "https://a.ntfy.sh/up",
            "https://ntfy.sh.evil.org/up",
            "https://evilntfy.sh/up",
            "https://example.org/up",
            "https://1.1.1.1/up",
            "https://[2606:4700:4700::1111]/up",
        ] {
            assert_eq!(validate_endpoint(u, &p).err(), Some(EndpointError::NotListed), "{u}");
        }
        assert_eq!(validate_endpoint("https://ntfy.sh:8443/up", &p).err(), Some(EndpointError::Port));
        assert_eq!(validate_endpoint("https://u@ntfy.sh/up", &p).err(), Some(EndpointError::Credentials));
        // Without a list every public host stays allowed.
        assert!(validate_endpoint("https://example.org/up", &Policy::production().restricted_to(None)).is_ok());
    }

    #[test]
    fn the_host_list_is_read_strictly() {
        assert_eq!(parse_allowed_hosts(" NTFY.sh, push.example.org. ").unwrap(), ["ntfy.sh", "push.example.org"]);
        for bad in ["", " ", "ntfy.sh,", "ntfy", "localhost", "a.local", "1.2.3.4", "127.1", "0x7f.0x1", "::1", "https://ntfy.sh", "ntfy.sh:443", "*.ntfy.sh", "ntfy.sh/up"] {
            assert!(parse_allowed_hosts(bad).is_err(), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn one_busy_host_leaves_slots_for_the_others() {
        let mut c = UnifiedPushClient::new();
        c.host_slot_wait = Duration::from_millis(50);
        let mut held = Vec::new();
        for _ in 0..MAX_CONCURRENT_PER_HOST {
            held.push(c.slot("slow.example.org").await.expect("a slot"));
        }
        assert!(c.slot("slow.example.org").await.is_none(), "the host is full");
        assert!(c.slot("other.example.org").await.is_some(), "others are not held up");
        held.pop();
        assert!(c.slot("slow.example.org").await.is_some());
    }

    #[test]
    fn backslash_trick_does_not_change_the_host() {
        // WHATWG parsing treats `\` as `/` in https URLs: the host is ntfy.sh
        // and the rest is a path, not credentials for 127.0.0.1.
        let (u, h) = validate_endpoint("https://ntfy.sh\\@127.0.0.1/up", &Policy::production()).unwrap();
        assert_eq!(h, EndpointHost::Domain("ntfy.sh".into()));
        assert_eq!(u.host_str(), Some("ntfy.sh"));
    }

    #[test]
    fn normalised_form_is_stable_and_drops_default_port() {
        let p = Policy::production();
        let (a, _) = validate_endpoint("HTTPS://Push.Example.COM:443/Path?x=1", &p).unwrap();
        assert_eq!(a.as_str(), "https://push.example.com/Path?x=1");
        let (b, _) = validate_endpoint(a.as_str(), &p).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn mixed_dns_answers_are_refused_as_a_whole() {
        let p = Policy::production();
        // Rebinding style answer: one public, one private.
        assert!(filter_resolved(&[ip("1.1.1.1"), ip("127.0.0.1")], &p).is_err());
        assert!(filter_resolved(&[ip("1.1.1.1"), ip("::ffff:10.0.0.1")], &p).is_err());
        assert!(filter_resolved(&[ip("2606:4700:4700::1111"), ip("169.254.169.254")], &p).is_err());
        assert!(filter_resolved(&[], &p).is_err());
        let ok = filter_resolved(&[ip("1.1.1.1"), ip("2606:4700:4700::1111")], &p).unwrap();
        assert_eq!(ok.len(), 2);
        assert!(ok.iter().all(|a| a.port() == 443));
    }

    #[test]
    fn host_limiter_caps_per_host_and_per_table() {
        let mut l = HostLimiter::default();
        let t0 = Instant::now();
        for _ in 0..HOST_WAKEUPS_PER_MINUTE {
            assert!(l.admit("a.example", t0));
        }
        assert!(!l.admit("a.example", t0));
        assert!(l.admit("b.example", t0));
        // The window rolls over.
        assert!(l.admit("a.example", t0 + HOST_WINDOW));
        // A full table refuses a new host until old windows expire.
        let mut l = HostLimiter::default();
        for i in 0..MAX_TRACKED_HOSTS {
            assert!(l.admit(&format!("h{i}.example"), t0));
        }
        assert!(!l.admit("new.example", t0));
        assert!(l.admit("new.example", t0 + HOST_WINDOW));
    }

    #[tokio::test]
    async fn production_client_refuses_private_destinations_without_connecting() {
        let c = UnifiedPushClient::new();
        for u in ["https://127.0.0.1/x", "https://localhost/x", "http://ntfy.sh/x", "https://ntfy.sh:8443/x", "https://[::1]/x"] {
            assert!(matches!(c.send_wakeup(u).await, WakeOutcome::Refused(_)), "{u}");
        }
    }
}
