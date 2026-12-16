//! Relay wire codec: every frame type of docs/PROTOCOL.md section 7, both
//! directions, protocol versions 3 and 4.
//!
//! The Swift implementation is the specification (docs/ANDROID.md 3.1):
//! `swift/Sources/PizziniCryptoCore/RelayWire.swift` and the frame code of
//! `RelayClient.swift`. `tests/vectors/relay_wire.json` holds the exact bytes
//! Swift produces; `tests/golden.rs` decodes and re-encodes every vector byte
//! for byte. Where the relay (`relay/src/main.rs`) parses a frame, the
//! `Direction::ToRelay` decoder applies the relay's checks, so a frame this
//! module accepts in that direction is one the relay would not drop at parse.
//!
//! No function here panics on any input: every length is checked before it is
//! used, no arithmetic can overflow (all offsets are bounded by the slice
//! length), and no allocation is larger than the input slice. A fuzz style
//! corpus test (`tests/hostile.rs`) exercises that.

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt};

/// Largest frame payload either side accepts (`MAX_FRAME_BYTES` of the relay,
/// `maxFrameBytes` of `RelayClient.swift:287`).
pub const MAX_FRAME_BYTES: u32 = 1024 * 1024;
/// Longest `to_id` / `from_id` the relay accepts (`MAX_PEER_ID_BYTES`).
pub const MAX_PEER_ID_BYTES: usize = 64;
/// Longest TTL the client asks for (`maxTTLSeconds`, 7 days); the relay clamps
/// to the same bound.
pub const MAX_TTL_SECONDS: u32 = 7 * 24 * 60 * 60;
/// COVER body length (`coverPayloadLen`).
pub const COVER_PAYLOAD_LEN: usize = 256;
/// Width of the binary SHA-256 in STATUS_RESPONSE (`statusBinHashLen`).
pub const STATUS_BIN_HASH_LEN: usize = 32;
/// Delivery token length on SEND and ACK (PROTOCOL 8.2). The codec does not
/// enforce it (the relay checks it after parsing); it is exported for callers.
pub const TOKEN_LEN: usize = 52;
/// HELLO nonce and signature lengths, key length.
pub const HELLO_NONCE_LEN: usize = 16;
pub const HELLO_SIG_LEN: usize = 64;
pub const KEY_LEN: usize = 33;
/// Longest device list a v4 HELLO may carry: `MAX_LIST_BYTES` in
/// `relay/src/device_auth_store.rs` (6 + 33 + 5 * 42 + 4 + 2 * 64 = 381).
/// Swift checks `<= 400` (`RelayClient.swift`, `sendHello`); the relay closes
/// the connection above 381. Rust uses the relay's number.
pub const MAX_LIST_BYTES: usize = 381;
/// REGISTER_PUSH token bounds (relay `MIN_PUSH_TOKEN_BYTES` / `MAX_PUSH_TOKEN_BYTES`).
pub const MIN_PUSH_TOKEN_BYTES: usize = 16;
pub const MAX_PUSH_TOKEN_BYTES: usize = 64;
/// UnifiedPush endpoint URL bounds (relay `unified_push::MIN_ENDPOINT_BYTES` /
/// `MAX_ENDPOINT_BYTES`). The relay does the full URL and address validation;
/// the codec only checks what it can without resolving anything.
pub const MIN_UNIFIED_PUSH_ENDPOINT_BYTES: usize = 12;
pub const MAX_UNIFIED_PUSH_ENDPOINT_BYTES: usize = 512;

/// Push service tag of REGISTER_PUSH / DEREGISTER_PUSH (docs/PROTOCOL.md 7.10a).
/// The legacy layout carries no tag and means APNs; 2 is reserved (FCM, not
/// implemented), every other value is unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushKind {
    Apns,
    UnifiedPush,
}

impl PushKind {
    pub const APNS_TAG: u8 = 1;
    pub const UNIFIED_PUSH_TAG: u8 = 3;

    pub fn tag(self) -> u8 {
        match self {
            PushKind::Apns => Self::APNS_TAG,
            PushKind::UnifiedPush => Self::UNIFIED_PUSH_TAG,
        }
    }

    pub fn from_tag(t: u8) -> Option<PushKind> {
        match t {
            Self::APNS_TAG => Some(PushKind::Apns),
            Self::UNIFIED_PUSH_TAG => Some(PushKind::UnifiedPush),
            _ => None,
        }
    }
}

/// What the codec can check about an endpoint URL without a URL parser or DNS:
/// length, printable ASCII only, `https://` prefix (any case). The relay
/// refuses the rest (credentials, ports, private hosts).
pub fn check_unified_push_endpoint(endpoint: &[u8]) -> Result<(), WireError> {
    if endpoint.len() < MIN_UNIFIED_PUSH_ENDPOINT_BYTES || endpoint.len() > MAX_UNIFIED_PUSH_ENDPOINT_BYTES {
        return Err(WireError::BadLength("push endpoint"));
    }
    if !endpoint.iter().all(|b| b.is_ascii_graphic()) || !endpoint[..8].eq_ignore_ascii_case(b"https://") {
        return Err(WireError::BadPushEndpoint);
    }
    Ok(())
}
/// Device ids of one account (`RelayWire.deviceRange`).
pub const DEVICE_MIN: u8 = 1;
pub const DEVICE_MAX: u8 = 5;

/// Frame type bytes.
pub mod frame_type {
    pub const HELLO: u8 = 1;
    pub const SEND: u8 = 2;
    pub const BUNDLE_REQUEST: u8 = 3;
    pub const BUNDLE_RESPONSE: u8 = 4;
    pub const REGISTER_PUSH: u8 = 5;
    pub const ACK: u8 = 6;
    // 7 was TOKEN_ISSUE in version 1 and is reserved.
    pub const STATUS_REQUEST: u8 = 8;
    pub const STATUS_RESPONSE: u8 = 9;
    pub const COVER: u8 = 10;
    pub const DEREGISTER_PUSH: u8 = 11;
    pub const REGISTER_CHAIN: u8 = 12;
    pub const CHAIN_SEED_DELIVERY: u8 = 13;
    /// Relay to client only: the refusal notice of PROTOCOL 7.14.5a.
    pub const REFUSED: u8 = 14;
    /// Client to relay: withdraw a chain this account registered (REGISTER_CHAIN's counterpart).
    pub const DEREGISTER_CHAIN: u8 = 15;
    /// Relay to client only: why a chain frame was not honoured (a diagnostic, never a promise).
    pub const CHAIN_NOTICE: u8 = 16;
}

/// HELLO signing tags (`RelayWire.helloTagV3` / `helloTagV4`).
pub const HELLO_TAG_V3: &[u8] = b"pizzini.hello.v3";
pub const HELLO_TAG_V4: &[u8] = b"pizzini.hello.v4";
/// HELLO v5, inside the post-quantum channel only (PROTOCOL 7.14.5).
pub const HELLO_TAG_V5: &[u8] = b"pizzini.hello.v5";
/// FIPS 204 context of `Q_id`'s signature over a HELLO v5.
pub const HELLO_PQ_CONTEXT: &[u8] = b"pizzini.pq.hello.v1";
/// Length of a `Q_id` certificate (`pq::CERT_LEN`) and of an ML-DSA-65 signature.
pub const Q_CERT_LEN: usize = 5371;
pub const Q_SIG_LEN: usize = 3309;

pub fn hello_tag(version: u8) -> &'static [u8] {
    match version {
        5 => HELLO_TAG_V5,
        4 => HELLO_TAG_V4,
        _ => HELLO_TAG_V3,
    }
}

#[inline]
pub fn device_in_range(d: u8) -> bool {
    (DEVICE_MIN..=DEVICE_MAX).contains(&d)
}

/// Why a frame could not be encoded or decoded. Carries no payload bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    /// The frame ended before a field did.
    Truncated,
    /// Bytes after the last field of a frame that allows none.
    TrailingBytes,
    /// A field does not fit its length prefix, or exceeds a protocol limit.
    TooLong(&'static str),
    /// A field has a length the protocol forbids.
    BadLength(&'static str),
    /// A device id outside `1..=5`.
    BadDevice,
    /// A HELLO version byte other than 3 or 4.
    BadVersion(u8),
    /// A frame type this direction never carries.
    UnexpectedType(u8),
    /// A frame type that does not exist.
    UnknownType(u8),
    /// A zero length payload (no type byte).
    Empty,
    /// A REGISTER_PUSH token that is all one byte (no entropy).
    LowEntropyToken,
    /// A REGISTER_PUSH / DEREGISTER_PUSH tag that is not 1 (APNs) or 3 (UnifiedPush).
    UnknownPushKind(u8),
    /// A UnifiedPush endpoint that is not printable ASCII starting with `https://`.
    BadPushEndpoint,
}

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Truncated => f.write_str("frame truncated"),
            Self::TrailingBytes => f.write_str("trailing bytes after frame"),
            Self::TooLong(w) => write!(f, "{w} too long"),
            Self::BadLength(w) => write!(f, "{w} has a bad length"),
            Self::BadDevice => f.write_str("device id out of range 1..=5"),
            Self::BadVersion(v) => write!(f, "unsupported protocol version {v}"),
            Self::UnexpectedType(t) => write!(f, "frame type {t} is not valid in this direction"),
            Self::UnknownType(t) => write!(f, "unknown frame type {t}"),
            Self::Empty => f.write_str("empty frame"),
            Self::LowEntropyToken => f.write_str("push token has no entropy"),
            Self::UnknownPushKind(k) => write!(f, "unknown push kind {k}"),
            Self::BadPushEndpoint => f.write_str("push endpoint is not an https URL"),
        }
    }
}

impl std::error::Error for WireError {}

/// Which side parses. `ToRelay` applies the relay's own parse rules
/// (`relay/src/main.rs`); `FromRelay` applies what a client accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    ToRelay,
    FromRelay,
}

// ---------------------------------------------------------------------
// Frames
// ---------------------------------------------------------------------

/// HELLO (type 1). `device_id`, `device_pub`, `list` and `device_signature`
/// exist only in version 4; in a version 3 HELLO they are `1`, empty, empty,
/// empty and are ignored by `encode`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    pub version: u8,
    pub peer_id: Vec<u8>,
    pub verify_key: Vec<u8>,
    pub timestamp: u64,
    pub nonce: Vec<u8>,
    pub device_id: u8,
    pub device_pub: Vec<u8>,
    pub list: Vec<u8>,
    pub signature: Vec<u8>,
    pub device_signature: Vec<u8>,
    /// Version 5 only (PROTOCOL 7.14.5): the certificate of `Q_id` and its ML-DSA-65 signature. Empty otherwise.
    pub q_cert: Vec<u8>,
    pub q_signature: Vec<u8>,
}

/// SEND (2) and ACK (6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Routed {
    pub to: Vec<u8>,
    /// Version 4 only; `1` in version 3.
    pub to_device: u8,
    pub ttl: u32,
    pub token: Vec<u8>,
    pub sealed: Vec<u8>,
}

/// BUNDLE_REQUEST (3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleRequest {
    pub to: Vec<u8>,
    pub to_device: u8,
    pub from: Vec<u8>,
    pub from_device: u8,
    pub hashcash_nonce: u64,
}

/// BUNDLE_RESPONSE (4) and CHAIN_SEED_DELIVERY (13): `to`, `from`, then the rest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FromAddressed {
    pub to: Vec<u8>,
    pub to_device: u8,
    pub from: Vec<u8>,
    pub from_device: u8,
    pub rest: Vec<u8>,
}

/// STATUS_RESPONSE (9). The two strings stay raw bytes so a re-encode is
/// byte exact even for invalid UTF-8.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusResponse {
    pub protocol_version: u8,
    pub git_dirty: u8,
    pub crate_version: Vec<u8>,
    pub git_sha: Vec<u8>,
    pub binary_sha256: [u8; STATUS_BIN_HASH_LEN],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Hello(Hello),
    Send(Routed),
    Ack(Routed),
    BundleRequest(BundleRequest),
    BundleResponse(FromAddressed),
    RegisterPush { token: Vec<u8> },
    /// REGISTER_PUSH, UnifiedPush layout: `u16blob endpoint`, `u8 3`. An old
    /// relay drops it (trailing byte); nothing is acknowledged either way.
    RegisterPushUnified { endpoint: String },
    StatusRequest,
    StatusResponse(StatusResponse),
    Cover { body: Vec<u8> },
    DeregisterPush,
    /// DEREGISTER_PUSH with a kind byte: removes only a registration of that kind.
    DeregisterPushKind { kind: PushKind },
    RegisterChain { chain_id: [u8; 16], root: [u8; 32], length: u32, version: u8 },
    ChainSeedDelivery(FromAddressed),
    /// DEREGISTER_CHAIN: `mode` 0 removes the chain at once, 1 lets it run out after a grace period at the relay.
    DeregisterChain { chain_id: [u8; 16], mode: u8 },
    /// CHAIN_NOTICE, relay to client only. `chain_id` is the relay scoped id the client gave the relay.
    ChainNotice { reason: u8, chain_id: [u8; 16] },
}

// ---------------------------------------------------------------------
// Primitive reader and writer
// ---------------------------------------------------------------------

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        if n > self.remaining() {
            return Err(WireError::Truncated);
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, WireError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Result<u32, WireError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self) -> Result<u64, WireError> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_be_bytes(a))
    }
    fn blob(&mut self) -> Result<&'a [u8], WireError> {
        let n = self.u16()? as usize;
        self.take(n)
    }
    fn peer_id(&mut self, limit: bool) -> Result<&'a [u8], WireError> {
        let b = self.blob()?;
        if limit && b.len() > MAX_PEER_ID_BYTES {
            return Err(WireError::TooLong("peer id"));
        }
        Ok(b)
    }
    fn device(&mut self) -> Result<u8, WireError> {
        let d = self.u8()?;
        if device_in_range(d) {
            Ok(d)
        } else {
            Err(WireError::BadDevice)
        }
    }
    fn rest(&mut self) -> &'a [u8] {
        let s = &self.buf[self.pos..];
        self.pos = self.buf.len();
        s
    }
    fn finish(&self) -> Result<(), WireError> {
        if self.remaining() == 0 {
            Ok(())
        } else {
            Err(WireError::TrailingBytes)
        }
    }
}

fn put_blob(out: &mut Vec<u8>, b: &[u8], what: &'static str) -> Result<(), WireError> {
    let n = u16::try_from(b.len()).map_err(|_| WireError::TooLong(what))?;
    out.extend_from_slice(&n.to_be_bytes());
    out.extend_from_slice(b);
    Ok(())
}

fn put_device(out: &mut Vec<u8>, d: u8) -> Result<(), WireError> {
    if !device_in_range(d) {
        return Err(WireError::BadDevice);
    }
    out.push(d);
    Ok(())
}

// ---------------------------------------------------------------------
// HELLO signing bytes
// ---------------------------------------------------------------------

/// The bytes both keys sign, before the tag prefix: `RelayWire.helloSigningPayload`.
/// `peer_id || verify_key || u64 timestamp || nonce`, and for version 4
/// additionally `u8 device_id || device_pub || u16_be(len(list)) || list`.
/// `peer_id`, `verify_key`, `nonce` and `device_pub` are NOT length prefixed
/// here (the relay's `build_hello_signing_payload*` does the same).
#[allow(clippy::too_many_arguments)]
pub fn hello_signing_payload(
    version: u8,
    peer_id: &[u8],
    verify_key: &[u8],
    timestamp: u64,
    nonce: &[u8],
    device_id: u8,
    device_pub: &[u8],
    list: &[u8],
) -> Result<Vec<u8>, WireError> {
    let mut d = Vec::with_capacity(peer_id.len() + verify_key.len() + 8 + nonce.len() + 1 + device_pub.len() + 2 + list.len());
    d.extend_from_slice(peer_id);
    d.extend_from_slice(verify_key);
    d.extend_from_slice(&timestamp.to_be_bytes());
    d.extend_from_slice(nonce);
    if version >= 4 {
        d.push(device_id);
        d.extend_from_slice(device_pub);
        put_blob(&mut d, list, "device list")?;
    }
    Ok(d)
}

/// The full signed message: `u16_be(len(tag)) || tag || hello_signing_payload`.
/// This is what the identity key and (version 4) the device key sign, and what
/// the relay rebuilds to verify (`build_hello_signing_payload`).
#[allow(clippy::too_many_arguments)]
pub fn hello_signing_message(
    version: u8,
    peer_id: &[u8],
    verify_key: &[u8],
    timestamp: u64,
    nonce: &[u8],
    device_id: u8,
    device_pub: &[u8],
    list: &[u8],
) -> Result<Vec<u8>, WireError> {
    let tag = hello_tag(version);
    let payload = hello_signing_payload(version, peer_id, verify_key, timestamp, nonce, device_id, device_pub, list)?;
    let mut out = Vec::with_capacity(2 + tag.len() + payload.len());
    out.extend_from_slice(&(tag.len() as u16).to_be_bytes());
    out.extend_from_slice(tag);
    out.extend_from_slice(&payload);
    Ok(out)
}

/// HELLO v5 signed message (PROTOCOL 7.14.5): the version 4 message under the version 5 tag, then the 32 byte channel binding
/// and the 32 byte fingerprint `F` of the certificate. The identity key, the device key and `Q_id` all sign exactly this.
#[allow(clippy::too_many_arguments)]
pub fn hello_v5_signing_message(
    peer_id: &[u8],
    verify_key: &[u8],
    timestamp: u64,
    nonce: &[u8],
    device_id: u8,
    device_pub: &[u8],
    list: &[u8],
    binding: &[u8; 32],
    fingerprint: &[u8; 32],
) -> Result<Vec<u8>, WireError> {
    let mut out = hello_signing_message(5, peer_id, verify_key, timestamp, nonce, device_id, device_pub, list)?;
    out.extend_from_slice(binding);
    out.extend_from_slice(fingerprint);
    Ok(out)
}

// ---------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------

impl Frame {
    pub fn frame_type(&self) -> u8 {
        match self {
            Frame::Hello(_) => frame_type::HELLO,
            Frame::Send(_) => frame_type::SEND,
            Frame::Ack(_) => frame_type::ACK,
            Frame::BundleRequest(_) => frame_type::BUNDLE_REQUEST,
            Frame::BundleResponse(_) => frame_type::BUNDLE_RESPONSE,
            Frame::RegisterPush { .. } | Frame::RegisterPushUnified { .. } => frame_type::REGISTER_PUSH,
            Frame::StatusRequest => frame_type::STATUS_REQUEST,
            Frame::StatusResponse(_) => frame_type::STATUS_RESPONSE,
            Frame::Cover { .. } => frame_type::COVER,
            Frame::DeregisterPush | Frame::DeregisterPushKind { .. } => frame_type::DEREGISTER_PUSH,
            Frame::RegisterChain { .. } => frame_type::REGISTER_CHAIN,
            Frame::ChainSeedDelivery(_) => frame_type::CHAIN_SEED_DELIVERY,
            Frame::DeregisterChain { .. } => frame_type::DEREGISTER_CHAIN,
            Frame::ChainNotice { .. } => frame_type::CHAIN_NOTICE,
        }
    }

    /// The frame payload (type byte first, no length prefix). `version` (3 or
    /// 4) selects the layout of the five addressed types; a HELLO carries its
    /// own version and `version` is ignored for it. Fails instead of
    /// truncating when a field does not fit its length prefix, when a device
    /// id (a field the layout has) is outside `1..=5`, or when the payload
    /// would exceed `MAX_FRAME_BYTES`.
    pub fn encode(&self, version: u8) -> Result<Vec<u8>, WireError> {
        let v4 = version == 4;
        let mut d = vec![self.frame_type()];
        match self {
            Frame::Hello(h) => {
                if h.version != 3 && h.version != 4 && h.version != 5 {
                    return Err(WireError::BadVersion(h.version));
                }
                let hv4 = h.version >= 4;
                d.push(h.version);
                put_blob(&mut d, &h.peer_id, "peer id")?;
                put_blob(&mut d, &h.verify_key, "verify key")?;
                d.extend_from_slice(&h.timestamp.to_be_bytes());
                put_blob(&mut d, &h.nonce, "nonce")?;
                if hv4 {
                    put_device(&mut d, h.device_id)?;
                    put_blob(&mut d, &h.device_pub, "device key")?;
                    put_blob(&mut d, &h.list, "device list")?;
                }
                put_blob(&mut d, &h.signature, "signature")?;
                if hv4 {
                    put_blob(&mut d, &h.device_signature, "device signature")?;
                }
                if h.version == 5 {
                    put_blob(&mut d, &h.q_cert, "post-quantum certificate")?;
                    put_blob(&mut d, &h.q_signature, "post-quantum signature")?;
                }
            }
            Frame::Send(r) | Frame::Ack(r) => {
                put_blob(&mut d, &r.to, "peer id")?;
                if v4 {
                    put_device(&mut d, r.to_device)?;
                }
                d.extend_from_slice(&r.ttl.to_be_bytes());
                put_blob(&mut d, &r.token, "token")?;
                d.extend_from_slice(&r.sealed);
            }
            Frame::BundleRequest(b) => {
                put_blob(&mut d, &b.to, "peer id")?;
                if v4 {
                    put_device(&mut d, b.to_device)?;
                }
                put_blob(&mut d, &b.from, "peer id")?;
                if v4 {
                    put_device(&mut d, b.from_device)?;
                }
                d.extend_from_slice(&b.hashcash_nonce.to_be_bytes());
            }
            Frame::BundleResponse(f) | Frame::ChainSeedDelivery(f) => {
                put_blob(&mut d, &f.to, "peer id")?;
                if v4 {
                    put_device(&mut d, f.to_device)?;
                }
                put_blob(&mut d, &f.from, "peer id")?;
                if v4 {
                    put_device(&mut d, f.from_device)?;
                }
                d.extend_from_slice(&f.rest);
            }
            Frame::RegisterPush { token } => put_blob(&mut d, token, "push token")?,
            Frame::RegisterPushUnified { endpoint } => {
                check_unified_push_endpoint(endpoint.as_bytes())?;
                put_blob(&mut d, endpoint.as_bytes(), "push endpoint")?;
                d.push(PushKind::UNIFIED_PUSH_TAG);
            }
            Frame::DeregisterPushKind { kind } => d.push(kind.tag()),
            Frame::StatusRequest | Frame::DeregisterPush => {}
            Frame::StatusResponse(s) => {
                d.push(s.protocol_version);
                d.push(s.git_dirty);
                put_blob(&mut d, &s.crate_version, "crate version")?;
                put_blob(&mut d, &s.git_sha, "git sha")?;
                d.push(STATUS_BIN_HASH_LEN as u8);
                d.extend_from_slice(&s.binary_sha256);
            }
            Frame::Cover { body } => d.extend_from_slice(body),
            Frame::RegisterChain { chain_id, root, length, version } => {
                d.extend_from_slice(chain_id);
                d.extend_from_slice(root);
                d.extend_from_slice(&length.to_be_bytes());
                // Version 0 keeps the 52 byte form of the first protocol; later versions append the version byte.
                match *version {
                    0 => {}
                    1 => d.push(1),
                    v => return Err(WireError::BadVersion(v)),
                }
            }
            Frame::DeregisterChain { chain_id, mode } => {
                if *mode > 1 {
                    return Err(WireError::BadLength("deregister mode"));
                }
                d.extend_from_slice(chain_id);
                d.push(*mode);
            }
            Frame::ChainNotice { reason, chain_id } => {
                d.push(*reason);
                d.extend_from_slice(chain_id);
            }
        }
        if d.len() > MAX_FRAME_BYTES as usize {
            return Err(WireError::TooLong("frame"));
        }
        Ok(d)
    }

    /// Parse a frame payload. `version` is the version of the connection
    /// (layout of the five addressed types); a HELLO names its own.
    ///
    /// `Direction::ToRelay` is what the relay accepts at parse time:
    /// peer ids at most 64 bytes, device ids in range, exact lengths and no
    /// trailing bytes where the relay forbids them (HELLO, BUNDLE_REQUEST,
    /// REGISTER_PUSH, REGISTER_CHAIN, DEREGISTER_PUSH), COVER of exactly 256
    /// bytes, push token rules. Only types a client sends are valid.
    ///
    /// `Direction::FromRelay` is what the relay hands a client: SEND, ACK,
    /// BUNDLE_REQUEST, BUNDLE_RESPONSE, CHAIN_SEED_DELIVERY, STATUS_RESPONSE.
    /// Peer ids are not length limited (the client does not, the relay already
    /// did), STATUS_RESPONSE tolerates trailing bytes (as the Swift client).
    pub fn decode(dir: Direction, version: u8, payload: &[u8]) -> Result<Frame, WireError> {
        let (&t, body) = payload.split_first().ok_or(WireError::Empty)?;
        let to_relay = dir == Direction::ToRelay;
        let v4 = version == 4;
        let mut r = Reader::new(body);
        use frame_type as ft;
        // Types each direction never carries.
        let allowed = if to_relay {
            matches!(
                t,
                ft::HELLO
                    | ft::SEND
                    | ft::BUNDLE_REQUEST
                    | ft::BUNDLE_RESPONSE
                    | ft::REGISTER_PUSH
                    | ft::ACK
                    | ft::STATUS_REQUEST
                    | ft::COVER
                    | ft::DEREGISTER_PUSH
                    | ft::REGISTER_CHAIN
                    | ft::CHAIN_SEED_DELIVERY
                    | ft::DEREGISTER_CHAIN
            )
        } else {
            matches!(
                t,
                ft::SEND
                    | ft::BUNDLE_REQUEST
                    | ft::BUNDLE_RESPONSE
                    | ft::ACK
                    | ft::STATUS_RESPONSE
                    | ft::CHAIN_SEED_DELIVERY
                    | ft::CHAIN_NOTICE
            )
        };
        if !allowed {
            return Err(if ((1..=13).contains(&t) && t != 7) || t == ft::DEREGISTER_CHAIN || t == ft::CHAIN_NOTICE { WireError::UnexpectedType(t) } else { WireError::UnknownType(t) });
        }
        let frame = match t {
            ft::HELLO => Frame::Hello(decode_hello(&mut r)?),
            ft::SEND | ft::ACK => {
                let to = r.peer_id(to_relay)?.to_vec();
                let to_device = if v4 { r.device()? } else { 1 };
                let ttl = r.u32()?;
                let token = r.blob()?.to_vec();
                let sealed = r.rest().to_vec();
                let routed = Routed { to, to_device, ttl, token, sealed };
                if t == ft::SEND { Frame::Send(routed) } else { Frame::Ack(routed) }
            }
            ft::BUNDLE_REQUEST => {
                let to = r.peer_id(to_relay)?.to_vec();
                let to_device = if v4 { r.device()? } else { 1 };
                let from = r.peer_id(to_relay)?.to_vec();
                let from_device = if v4 { r.device()? } else { 1 };
                let hashcash_nonce = r.u64()?;
                r.finish()?;
                Frame::BundleRequest(BundleRequest { to, to_device, from, from_device, hashcash_nonce })
            }
            ft::BUNDLE_RESPONSE | ft::CHAIN_SEED_DELIVERY => {
                let to = r.peer_id(to_relay)?.to_vec();
                let to_device = if v4 { r.device()? } else { 1 };
                let from = r.peer_id(to_relay)?.to_vec();
                let from_device = if v4 { r.device()? } else { 1 };
                let rest = r.rest().to_vec();
                let f = FromAddressed { to, to_device, from, from_device, rest };
                if t == ft::BUNDLE_RESPONSE { Frame::BundleResponse(f) } else { Frame::ChainSeedDelivery(f) }
            }
            ft::REGISTER_PUSH => {
                let value = r.blob()?.to_vec();
                // No tag byte is the legacy APNs layout. One tag byte may follow.
                let kind = if r.remaining() == 0 {
                    PushKind::Apns
                } else {
                    let t = r.u8()?;
                    PushKind::from_tag(t).ok_or(WireError::UnknownPushKind(t))?
                };
                r.finish()?;
                match kind {
                    PushKind::Apns => {
                        let token = value;
                        if token.is_empty() {
                            return Err(WireError::BadLength("push token"));
                        }
                        if token.len() < MIN_PUSH_TOKEN_BYTES || token.len() > MAX_PUSH_TOKEN_BYTES {
                            return Err(WireError::BadLength("push token"));
                        }
                        if token.iter().all(|&b| b == token[0]) {
                            return Err(WireError::LowEntropyToken);
                        }
                        Frame::RegisterPush { token }
                    }
                    PushKind::UnifiedPush => {
                        check_unified_push_endpoint(&value)?;
                        // Printable ASCII was just checked, so this is valid UTF-8.
                        Frame::RegisterPushUnified { endpoint: String::from_utf8(value).map_err(|_| WireError::BadPushEndpoint)? }
                    }
                }
            }
            // The relay ignores bytes after the type of a STATUS_REQUEST.
            ft::STATUS_REQUEST => Frame::StatusRequest,
            ft::DEREGISTER_PUSH => {
                if r.remaining() == 0 {
                    Frame::DeregisterPush
                } else {
                    let t = r.u8()?;
                    r.finish()?;
                    Frame::DeregisterPushKind { kind: PushKind::from_tag(t).ok_or(WireError::UnknownPushKind(t))? }
                }
            }
            ft::COVER => {
                if body.len() != COVER_PAYLOAD_LEN {
                    return Err(WireError::BadLength("cover body"));
                }
                Frame::Cover { body: body.to_vec() }
            }
            ft::REGISTER_CHAIN => {
                let mut chain_id = [0u8; 16];
                chain_id.copy_from_slice(r.take(16)?);
                let mut root = [0u8; 32];
                root.copy_from_slice(r.take(32)?);
                let length = r.u32()?;
                // Exactly one encoding per version: no byte means version 0, one byte may only say 1.
                let version = if r.remaining() == 0 { 0 } else { r.u8()? };
                if version > 1 || (version == 0 && r.pos > 52) {
                    return Err(WireError::BadVersion(version));
                }
                r.finish()?;
                Frame::RegisterChain { chain_id, root, length, version }
            }
            ft::DEREGISTER_CHAIN => {
                let mut chain_id = [0u8; 16];
                chain_id.copy_from_slice(r.take(16)?);
                let mode = r.u8()?;
                r.finish()?;
                if mode > 1 {
                    return Err(WireError::BadLength("deregister mode"));
                }
                Frame::DeregisterChain { chain_id, mode }
            }
            ft::CHAIN_NOTICE => {
                let reason = r.u8()?;
                let mut chain_id = [0u8; 16];
                chain_id.copy_from_slice(r.take(16)?);
                r.finish()?;
                Frame::ChainNotice { reason, chain_id }
            }
            ft::STATUS_RESPONSE => {
                let protocol_version = r.u8()?;
                let git_dirty = r.u8()?;
                let crate_version = r.blob()?.to_vec();
                let git_sha = r.blob()?.to_vec();
                if r.u8()? as usize != STATUS_BIN_HASH_LEN {
                    return Err(WireError::BadLength("binary hash"));
                }
                let mut binary_sha256 = [0u8; STATUS_BIN_HASH_LEN];
                binary_sha256.copy_from_slice(r.take(STATUS_BIN_HASH_LEN)?);
                Frame::StatusResponse(StatusResponse { protocol_version, git_dirty, crate_version, git_sha, binary_sha256 })
            }
            other => return Err(WireError::UnknownType(other)),
        };
        Ok(frame)
    }
}

fn decode_hello(r: &mut Reader<'_>) -> Result<Hello, WireError> {
    let version = r.u8()?;
    if version != 3 && version != 4 && version != 5 {
        return Err(WireError::BadVersion(version));
    }
    let peer_id = r.blob()?.to_vec();
    let verify_key = r.blob()?.to_vec();
    if verify_key.len() != KEY_LEN {
        return Err(WireError::BadLength("verify key"));
    }
    let timestamp = r.u64()?;
    let nonce = r.blob()?.to_vec();
    if nonce.len() != HELLO_NONCE_LEN {
        return Err(WireError::BadLength("nonce"));
    }
    let (mut device_id, mut device_pub, mut list) = (1u8, Vec::new(), Vec::new());
    if version >= 4 {
        device_id = r.device()?;
        device_pub = r.blob()?.to_vec();
        if device_pub.len() != KEY_LEN {
            return Err(WireError::BadLength("device key"));
        }
        list = r.blob()?.to_vec();
        if list.len() > MAX_LIST_BYTES {
            return Err(WireError::TooLong("device list"));
        }
    }
    let signature = r.blob()?.to_vec();
    if signature.len() != HELLO_SIG_LEN {
        return Err(WireError::BadLength("signature"));
    }
    let mut device_signature = Vec::new();
    if version >= 4 {
        device_signature = r.blob()?.to_vec();
        if device_signature.len() != HELLO_SIG_LEN {
            return Err(WireError::BadLength("device signature"));
        }
    }
    let (mut q_cert, mut q_signature) = (Vec::new(), Vec::new());
    if version == 5 {
        q_cert = r.blob()?.to_vec();
        if q_cert.len() != Q_CERT_LEN {
            return Err(WireError::BadLength("post-quantum certificate"));
        }
        q_signature = r.blob()?.to_vec();
        if q_signature.len() != Q_SIG_LEN {
            return Err(WireError::BadLength("post-quantum signature"));
        }
    }
    r.finish()?;
    Ok(Hello { version, peer_id, verify_key, timestamp, nonce, device_id, device_pub, list, signature, device_signature, q_cert, q_signature })
}

// ---------------------------------------------------------------------
// What a client does with a frame from the relay (RelayClient.handleFrame)
// ---------------------------------------------------------------------

/// The relay's self report (`RelayStatus` of `RelayClient.swift`). The strings
/// are lossy: invalid UTF-8 becomes the empty string, as in Swift.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayStatus {
    pub protocol_version: u8,
    /// 0 clean, 1 dirty, 2 unknown.
    pub git_dirty: u8,
    pub crate_version: String,
    pub git_sha: String,
    pub binary_sha256: [u8; STATUS_BIN_HASH_LEN],
}

/// A frame from the relay, reduced to what `RelayClientDelegate` receives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Incoming {
    Send { sealed: Vec<u8> },
    Ack { sealed: Vec<u8> },
    BundleRequest { from: Vec<u8>, from_device: u8 },
    BundleResponse { from: Vec<u8>, from_device: u8, bundle: Vec<u8> },
    ChainSeed { from: Vec<u8>, from_device: u8, sealed: Vec<u8> },
    Status(RelayStatus),
    /// The relay refused the HELLO because it remembers another post-quantum identity for this account (PROTOCOL 7.14.5a):
    /// `reason` 1 = another `Q_id` is pinned, 2 = a HELLO without `Q_id` for a pinned account, 3 = the relay's pin table is
    /// full; `days` = whole days until the pin lapses if that identity stops connecting (0 when unknown). Sent only to a
    /// peer that proved possession of its keys, then the relay closes.
    Refused { reason: u8, days: u8 },
    /// CHAIN_NOTICE (type 16): the relay says why it did not honour a chain frame. `chain_id` is the relay scoped id this
    /// client gave the relay. A hint that may be missing or late (the relay rations them), never a promise.
    ChainNotice { reason: u8, chain_id: [u8; 16] },
}

/// `RelayClient.handleFrame` / `handleV4Addressed`. Returns `None` for an
/// empty payload, an unknown type, and any malformed frame (those are dropped
/// silently, the connection stays up). Leniencies copied from Swift on
/// purpose: bytes after the two ids of a BUNDLE_REQUEST (the hashcash nonce)
/// are not read, peer ids have no length limit, bytes after the hash of a
/// STATUS_RESPONSE are ignored. In version 3 `from_device` is 1.
pub fn parse_incoming(version: u8, payload: &[u8]) -> Option<Incoming> {
    let (&t, body) = payload.split_first()?;
    let v4 = version == 4;
    let mut r = Reader::new(body);
    use frame_type as ft;
    match t {
        ft::SEND | ft::ACK => {
            r.blob().ok()?;
            if v4 {
                r.device().ok()?;
            }
            r.u32().ok()?;
            r.blob().ok()?;
            let sealed = r.rest().to_vec();
            Some(if t == ft::SEND { Incoming::Send { sealed } } else { Incoming::Ack { sealed } })
        }
        ft::BUNDLE_REQUEST => {
            r.blob().ok()?;
            if v4 {
                r.device().ok()?;
            }
            let from = r.blob().ok()?.to_vec();
            let from_device = if v4 { r.device().ok()? } else { 1 };
            Some(Incoming::BundleRequest { from, from_device })
        }
        ft::BUNDLE_RESPONSE | ft::CHAIN_SEED_DELIVERY => {
            r.blob().ok()?;
            if v4 {
                r.device().ok()?;
            }
            let from = r.blob().ok()?.to_vec();
            let from_device = if v4 { r.device().ok()? } else { 1 };
            let rest = r.rest().to_vec();
            Some(if t == ft::BUNDLE_RESPONSE {
                Incoming::BundleResponse { from, from_device, bundle: rest }
            } else {
                Incoming::ChainSeed { from, from_device, sealed: rest }
            })
        }
        ft::REFUSED => {
            let reason = r.u8().ok()?;
            let days = r.u8().ok()?;
            Some(Incoming::Refused { reason, days })
        }
        ft::CHAIN_NOTICE => {
            let reason = r.u8().ok()?;
            let mut chain_id = [0u8; 16];
            chain_id.copy_from_slice(r.take(16).ok()?);
            if r.remaining() != 0 {
                return None;
            }
            Some(Incoming::ChainNotice { reason, chain_id })
        }
        ft::STATUS_RESPONSE => {
            let protocol_version = r.u8().ok()?;
            let git_dirty = r.u8().ok()?;
            let crate_version = r.blob().ok()?;
            let git_sha = r.blob().ok()?;
            if r.u8().ok()? as usize != STATUS_BIN_HASH_LEN {
                return None;
            }
            let mut binary_sha256 = [0u8; STATUS_BIN_HASH_LEN];
            binary_sha256.copy_from_slice(r.take(STATUS_BIN_HASH_LEN).ok()?);
            Some(Incoming::Status(RelayStatus {
                protocol_version,
                git_dirty,
                crate_version: String::from_utf8(crate_version.to_vec()).unwrap_or_default(),
                git_sha: String::from_utf8(git_sha.to_vec()).unwrap_or_default(),
                binary_sha256,
            }))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------
// Framing
// ---------------------------------------------------------------------

/// `u32_be(len) || payload`. Fails above `MAX_FRAME_BYTES`.
pub fn encode_framed(payload: &[u8]) -> Result<Vec<u8>, WireError> {
    if payload.len() > MAX_FRAME_BYTES as usize {
        return Err(WireError::TooLong("frame"));
    }
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Incremental frame reader: the Swift `readBuffer` / `drainFrames` pair. It
/// reads in chunks of at most 64 KiB (`scheduleRead`), refuses a length above
/// `MAX_FRAME_BYTES` as soon as the four length bytes are in (before it
/// buffers the body), and keeps its state in `buf`, so `next_frame` is cancel
/// safe inside `select!`.
pub struct FrameReader<R> {
    reader: R,
    buf: Vec<u8>,
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    pub fn new(reader: R) -> Self {
        Self { reader, buf: Vec::new() }
    }

    /// One complete payload, `Ok(None)` at a clean end of stream (a partial
    /// frame at EOF is dropped, as Swift does), `Err` with `InvalidData` for an
    /// oversize length. A zero length frame yields an empty payload.
    pub async fn next_frame(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            if let Some(p) = self.take_buffered()? {
                return Ok(Some(p));
            }
            let mut chunk = [0u8; 16 * 1024];
            let n = self.reader.read(&mut chunk).await?;
            if n == 0 {
                return Ok(None);
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }

    /// Bytes buffered but not yet returned as a frame.
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    fn take_buffered(&mut self) -> io::Result<Option<Vec<u8>>> {
        if self.buf.len() < 4 {
            return Ok(None);
        }
        let len = u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]);
        if len > MAX_FRAME_BYTES {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("frame of {len} bytes exceeds the limit")));
        }
        let total = 4 + len as usize;
        if self.buf.len() < total {
            return Ok(None);
        }
        let payload = self.buf[4..total].to_vec();
        self.buf.drain(..total);
        Ok(Some(payload))
    }
}
