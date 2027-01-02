//! What the new phone shows as a QR code (`TransferQRPayload` of `TransferChannel.swift`, PROTOCOL 21.3 and 21.5):
//! `pizzini-transfer:1:` followed by base64url (no padding) of
//! `u8 version = 1 || [32] X25519 public key || [32] code || service name (UTF-8, 8 to 32 bytes of [A-Za-z0-9-])`.
//! A phone that is about to be LINKED uses version 2, which adds its own device public key (33 bytes) before the name:
//! `2 || key || code || device_pub(33) || name`. Rendering the code as an image is the platform's business.

use rand::TryRngCore;
use zeroize::Zeroize;

use super::noise;

pub const PREFIX: &str = "pizzini-transfer:1:";
pub const SERVICE_TYPE: &str = "_pizzini-xfer._tcp";

#[derive(Clone, PartialEq, Eq)]
pub struct TransferQrPayload {
    pub public_key: [u8; 32],
    pub code: [u8; 32],
    pub service_name: String,
    /// The new device's own key (linking only).
    pub device_public: Option<[u8; 33]>,
}

/// `code` is the pre-shared secret of the handshake: never printed, wiped with the value.
impl std::fmt::Debug for TransferQrPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransferQrPayload").field("service_name", &self.service_name).field("linking", &self.device_public.is_some()).finish_non_exhaustive()
    }
}

impl Drop for TransferQrPayload {
    fn drop(&mut self) {
        self.code.zeroize();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QrParseError {
    NotATransferCode,
    Malformed,
}

const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Base64 of the URL safe alphabet without padding.
pub fn base64url_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8) | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..=chunk.len() {
            let c = STD[((n >> (18 - 6 * i)) & 63) as usize] as char;
            out.push(match c {
                '+' => '-',
                '/' => '_',
                other => other,
            });
        }
    }
    out
}

/// Inverse of [`base64url_encode`]. Like the Swift decoder it also takes the standard alphabet and trailing padding.
pub fn base64url_decode(s: &str) -> Option<Vec<u8>> {
    let mut chars: Vec<u8> = s.bytes().map(|b| match b {
        b'-' => b'+',
        b'_' => b'/',
        other => other,
    }).collect();
    while chars.len() % 4 != 0 {
        chars.push(b'=');
    }
    let pad = chars.iter().rev().take_while(|c| **c == b'=').count();
    if pad > 2 || chars[..chars.len() - pad].contains(&b'=') {
        return None;
    }
    let mut out = Vec::with_capacity(chars.len() / 4 * 3);
    for quad in chars.chunks(4) {
        let mut n: u32 = 0;
        let mut valid = 0;
        for c in quad {
            n <<= 6;
            if *c != b'=' {
                n |= STD.iter().position(|a| a == c)? as u32;
                valid += 1;
            }
        }
        let bytes = n.to_be_bytes();
        match valid {
            4 => out.extend_from_slice(&bytes[1..4]),
            3 => out.extend_from_slice(&bytes[1..3]),
            2 => out.push(bytes[1]),
            _ => return None,
        }
    }
    Some(out)
}

impl TransferQrPayload {
    pub fn encoded(&self) -> String {
        let mut d = vec![if self.device_public.is_some() { 2 } else { 1 }];
        d.extend_from_slice(&self.public_key);
        d.extend_from_slice(&self.code);
        if let Some(dp) = &self.device_public {
            d.extend_from_slice(dp);
        }
        d.extend_from_slice(self.service_name.as_bytes());
        format!("{PREFIX}{}", base64url_encode(&d))
    }

    pub fn parse(text: &str) -> Result<TransferQrPayload, QrParseError> {
        let Some(rest) = text.strip_prefix(PREFIX) else { return Err(QrParseError::NotATransferCode) };
        let raw = base64url_decode(rest).ok_or(QrParseError::Malformed)?;
        if raw.len() < 1 + 32 + 32 + 8 || raw.len() > 1 + 32 + 32 + 33 + 32 || !(raw[0] == 1 || raw[0] == 2) {
            return Err(QrParseError::Malformed);
        }
        let with_device = raw[0] == 2;
        let public_key: [u8; 32] = raw[1..33].try_into().unwrap();
        let code: [u8; 32] = raw[33..65].try_into().unwrap();
        let mut name_start = 65;
        let mut device_public = None;
        if with_device {
            if raw.len() < 1 + 32 + 32 + 33 + 8 {
                return Err(QrParseError::Malformed);
            }
            device_public = Some(<[u8; 33]>::try_from(&raw[name_start..name_start + 33]).unwrap());
            name_start += 33;
        } else if raw.len() > 1 + 32 + 32 + 32 {
            return Err(QrParseError::Malformed);
        }
        let name = std::str::from_utf8(&raw[name_start..]).map_err(|_| QrParseError::Malformed)?;
        let count = name.chars().count();
        if !(8..=32).contains(&count) || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(QrParseError::Malformed);
        }
        Ok(TransferQrPayload { public_key, code, service_name: name.to_string(), device_public })
    }

    /// Fresh key pair, code and service name (`pz-` + 16 hex digits) for one transfer. Returns the payload and the private key
    /// the new phone keeps (wiped by the caller when the flow ends).
    pub fn make() -> (TransferQrPayload, [u8; 32]) {
        let mut private = [0u8; 32];
        let mut code = [0u8; 32];
        let mut name = [0u8; 8];
        let mut rng = rand::rngs::OsRng;
        rng.try_fill_bytes(&mut private).expect("the system random source must work");
        rng.try_fill_bytes(&mut code).expect("the system random source must work");
        rng.try_fill_bytes(&mut name).expect("the system random source must work");
        let payload = TransferQrPayload {
            public_key: noise::public_key(&private),
            code,
            service_name: format!("pz-{}", crate::backup::to_hex(&name)),
            device_public: None,
        };
        code.zeroize();
        (payload, private)
    }
}
