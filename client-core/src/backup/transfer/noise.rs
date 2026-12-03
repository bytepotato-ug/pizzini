//! `Noise_NKpsk0_25519_ChaChaPoly_SHA256` (noiseprotocol.org, revision 34), the handshake of a transfer, on the primitives the
//! crate already has: X25519 (`x25519-dalek`), ChaCha20-Poly1305, HMAC-SHA-256 and SHA-256. It is written the way
//! `TransferChannel.swift` writes it on CryptoKit, so the bytes are the same.
//!
//! ```text
//!   <- s                                  (the new phone's static key, from the QR)
//!   -> psk, e, es   [payload 01]          (old phone, the initiator)
//!   <- e, ee        [payload 01]          (new phone, the responder)
//! ```
//!
//! The 32 byte `code` of the QR is the pre shared key (`psk0`). The prologue binds the protocol version, the service name and
//! the SHA-256 of the code into the transcript.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};
use zeroize::{Zeroize, Zeroizing};

use crate::backup::error::TransferError;

pub const PROTOCOL_NAME: &str = "Noise_NKpsk0_25519_ChaChaPoly_SHA256";
pub const PROTOCOL_VERSION: u8 = 1;

type HmacSha256 = Hmac<Sha256>;

/// The public half of an X25519 private key (clamped as the primitive does).
pub fn public_key(private: &[u8; 32]) -> [u8; 32] {
    x25519(*private, X25519_BASEPOINT_BYTES)
}

/// X25519 agreement. An all zero result (a low order point) is refused.
fn dh(private: &[u8; 32], public: &[u8]) -> Result<Zeroizing<[u8; 32]>, TransferError> {
    let public: [u8; 32] = public.try_into().map_err(|_| TransferError::HandshakeFailed)?;
    let out = Zeroizing::new(x25519(*private, public));
    if out.iter().all(|b| *b == 0) {
        return Err(TransferError::HandshakeFailed);
    }
    Ok(out)
}

fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut m = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC takes any key length");
    m.update(data);
    m.finalize().into_bytes().into()
}

/// Noise HKDF (HMAC-SHA256 based, section 4.3 of the specification): `outputs` of 32 bytes each.
fn noise_hkdf(chaining_key: &[u8; 32], input: &[u8], outputs: usize) -> Vec<Zeroizing<[u8; 32]>> {
    let temp = Zeroizing::new(hmac(chaining_key, input));
    let mut out = Vec::with_capacity(outputs);
    let mut previous: Vec<u8> = Vec::new();
    for i in 1..=outputs {
        let mut data = previous.clone();
        data.push(i as u8);
        let block = hmac(&*temp, &data);
        previous = block.to_vec();
        out.push(Zeroizing::new(block));
    }
    previous.zeroize();
    out
}

/// Nonce of the Noise convention: four zero bytes, then the counter as a little endian u64.
pub fn noise_nonce(n: u64) -> [u8; 12] {
    let mut b = [0u8; 12];
    b[4..].copy_from_slice(&n.to_le_bytes());
    b
}

/// One direction of the transport: a key and a strictly increasing counter.
pub struct CipherState {
    key: Zeroizing<[u8; 32]>,
    counter: u64,
}

impl CipherState {
    pub fn new(key: [u8; 32]) -> Self {
        Self { key: Zeroizing::new(key), counter: 0 }
    }

    pub fn counter(&self) -> u64 {
        self.counter
    }

    /// Seal `plaintext` (no associated data): ciphertext followed by the tag.
    pub fn seal(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&*self.key));
        let out = cipher.encrypt(Nonce::from_slice(&noise_nonce(self.counter)), plaintext).expect("sealing into a vector cannot fail");
        self.counter += 1;
        out
    }

    /// Open a frame. The counter advances only on success, so a failed frame leaves the stream where it was.
    pub fn open(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, TransferError> {
        if ciphertext.len() < 16 {
            return Err(TransferError::FrameAuthenticationFailed);
        }
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&*self.key));
        let plain = cipher
            .decrypt(Nonce::from_slice(&noise_nonce(self.counter)), ciphertext)
            .map_err(|_| TransferError::FrameAuthenticationFailed)?;
        self.counter += 1;
        Ok(plain)
    }
}

/// Noise SymmetricState and the NKpsk0 token sequence.
#[derive(Clone)]
struct SymmetricState {
    chaining_key: Zeroizing<[u8; 32]>,
    hash: [u8; 32],
    cipher_key: Option<Zeroizing<[u8; 32]>>,
    cipher_counter: u64,
}

impl SymmetricState {
    fn new(prologue: &[u8], responder_static: &[u8; 32]) -> Self {
        // len(name) > 32 bytes: h = SHA-256(name).
        let hash: [u8; 32] = Sha256::digest(PROTOCOL_NAME.as_bytes()).into();
        let mut s = Self { chaining_key: Zeroizing::new(hash), hash, cipher_key: None, cipher_counter: 0 };
        s.mix_hash(prologue);
        // Pre message `<- s`: the responder's static public key.
        s.mix_hash(responder_static);
        s
    }

    fn mix_hash(&mut self, data: &[u8]) {
        let mut h = Sha256::new();
        h.update(self.hash);
        h.update(data);
        self.hash = h.finalize().into();
    }

    fn mix_key(&mut self, input: &[u8]) {
        let out = noise_hkdf(&self.chaining_key, input, 2);
        self.chaining_key = Zeroizing::new(*out[0]);
        self.cipher_key = Some(Zeroizing::new(*out[1]));
        self.cipher_counter = 0;
    }

    fn mix_key_and_hash(&mut self, input: &[u8]) {
        let out = noise_hkdf(&self.chaining_key, input, 3);
        self.chaining_key = Zeroizing::new(*out[0]);
        self.mix_hash(&*out[1]);
        self.cipher_key = Some(Zeroizing::new(*out[2]));
        self.cipher_counter = 0;
    }

    fn encrypt_and_hash(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let Some(key) = &self.cipher_key else {
            self.mix_hash(plaintext);
            return plaintext.to_vec();
        };
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&**key));
        let out = cipher
            .encrypt(Nonce::from_slice(&noise_nonce(self.cipher_counter)), Payload { msg: plaintext, aad: &self.hash })
            .expect("sealing into a vector cannot fail");
        self.cipher_counter += 1;
        self.mix_hash(&out);
        out
    }

    fn decrypt_and_hash(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, TransferError> {
        let Some(key) = &self.cipher_key else {
            self.mix_hash(ciphertext);
            return Ok(ciphertext.to_vec());
        };
        if ciphertext.len() < 16 {
            return Err(TransferError::HandshakeFailed);
        }
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&**key));
        let plain = cipher
            .decrypt(Nonce::from_slice(&noise_nonce(self.cipher_counter)), Payload { msg: ciphertext, aad: &self.hash })
            .map_err(|_| TransferError::HandshakeFailed)?;
        self.cipher_counter += 1;
        self.mix_hash(ciphertext);
        Ok(plain)
    }

    fn split(&self) -> (CipherState, CipherState, [u8; 32]) {
        let out = noise_hkdf(&self.chaining_key, &[], 2);
        (CipherState::new(*out[0]), CipherState::new(*out[1]), self.hash)
    }
}

/// `prologue = "pizzini.transfer.v1" 00 service_name 00 SHA-256(code)`.
pub fn prologue(service_name: &str, code: &[u8; 32]) -> Vec<u8> {
    let mut p = b"pizzini.transfer.v1".to_vec();
    p.push(0);
    p.extend_from_slice(service_name.as_bytes());
    p.push(0);
    p.extend_from_slice(&Sha256::digest(code));
    p
}

/// What a finished handshake leaves: a cipher state per direction and the handshake hash (the check number comes from it).
pub struct Outcome {
    pub send: CipherState,
    pub receive: CipherState,
    pub handshake_hash: [u8; 32],
}

/// The first message and the state needed to read the reply (initiator, old phone).
pub struct InitiatorFirst {
    pub message: Vec<u8>,
    state: SymmetricState,
    ephemeral: Zeroizing<[u8; 32]>,
}

/// `-> psk, e, es [payload]`.
pub fn initiator_start(
    responder_static: &[u8; 32],
    code: &[u8; 32],
    prologue: &[u8],
    ephemeral_private: [u8; 32],
) -> Result<InitiatorFirst, TransferError> {
    let ephemeral = Zeroizing::new(ephemeral_private);
    let mut s = SymmetricState::new(prologue, responder_static);
    s.mix_key_and_hash(code); // psk
    let e = public_key(&ephemeral);
    s.mix_hash(&e);
    s.mix_key(&e); // e (psk mode: also MixKey)
    let es = dh(&ephemeral, responder_static)?;
    s.mix_key(&*es); // es
    let payload = s.encrypt_and_hash(&[PROTOCOL_VERSION]);
    let mut message = e.to_vec();
    message.extend_from_slice(&payload);
    Ok(InitiatorFirst { message, state: s, ephemeral })
}

/// `<- e, ee [payload]`, then `Split()`.
pub fn initiator_finish(first: InitiatorFirst, reply: &[u8]) -> Result<Outcome, TransferError> {
    if reply.len() < 32 + 16 {
        return Err(TransferError::HandshakeFailed);
    }
    let mut s = first.state;
    let re = &reply[..32];
    s.mix_hash(re);
    s.mix_key(re); // e
    let ee = dh(&first.ephemeral, re)?;
    s.mix_key(&*ee); // ee
    let payload = s.decrypt_and_hash(&reply[32..])?;
    if payload != [PROTOCOL_VERSION] {
        return Err(TransferError::HandshakeFailed);
    }
    let (c1, c2, h) = s.split();
    Ok(Outcome { send: c1, receive: c2, handshake_hash: h })
}

/// The responder (new phone): read the first message, answer, `Split()`. Returns the reply message and the outcome.
pub fn responder_accept(
    message: &[u8],
    static_private: &[u8; 32],
    code: &[u8; 32],
    prologue: &[u8],
    ephemeral_private: [u8; 32],
) -> Result<(Vec<u8>, Outcome), TransferError> {
    if message.len() < 32 + 16 {
        return Err(TransferError::HandshakeFailed);
    }
    let ephemeral = Zeroizing::new(ephemeral_private);
    let mut s = SymmetricState::new(prologue, &public_key(static_private));
    s.mix_key_and_hash(code); // psk
    let re = &message[..32];
    s.mix_hash(re);
    s.mix_key(re); // e
    let es = dh(static_private, re)?;
    s.mix_key(&*es); // es
    let payload = s.decrypt_and_hash(&message[32..])?;
    if payload != [PROTOCOL_VERSION] {
        return Err(TransferError::HandshakeFailed);
    }
    let e = public_key(&ephemeral);
    s.mix_hash(&e);
    s.mix_key(&e); // e
    let ee = dh(&ephemeral, re)?;
    s.mix_key(&*ee); // ee
    let out = s.encrypt_and_hash(&[PROTOCOL_VERSION]);
    let (c1, c2, h) = s.split();
    let mut reply = e.to_vec();
    reply.extend_from_slice(&out);
    Ok((reply, Outcome { send: c2, receive: c1, handshake_hash: h }))
}

/// The six digit check number both phones show: `HKDF-SHA-256(ikm = h, salt = empty, info = "pizzini.transfer.check-number", 4)`
/// read as a big endian u32, modulo 1,000,000, zero padded.
pub fn check_number(handshake_hash: &[u8; 32]) -> String {
    let hk = hkdf::Hkdf::<Sha256>::new(None, handshake_hash);
    let mut okm = [0u8; 4];
    hk.expand(b"pizzini.transfer.check-number", &mut okm).expect("4 bytes is a valid HKDF output length");
    format!("{:06}", u32::from_be_bytes(okm) % 1_000_000)
}
