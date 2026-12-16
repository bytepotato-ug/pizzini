//! The authenticated channel of a transfer (`TransferSecureChannel` of `TransferChannel.swift`, PROTOCOL 21.3).
//!
//! Handshake messages travel as `u16_be length || bytes` (length 48 to 256). After the handshake each direction has its own
//! ChaCha20-Poly1305 key and a 64 bit counter nonce; a frame is `u32_be length || ChaCha20-Poly1305(type || body)` with the
//! length counting the ciphertext including its 16 byte tag, at most 128 KiB. A replayed, dropped, duplicated or reordered
//! frame fails authentication because the receiver's counter no longer matches.

use std::sync::Arc;
use std::time::Duration;

use rand::TryRngCore;
use tokio::sync::Mutex;
use zeroize::Zeroize;

use super::frame::TransferFrame;
use super::noise::{self, CipherState, Outcome};
use super::Transport;
use crate::backup::error::TransferError;
use crate::backup::PutBe;

pub const MAXIMUM_CIPHERTEXT: usize = 128 * 1024;

/// An established, authenticated channel: send and receive frames.
pub struct SecureChannel {
    transport: Arc<dyn Transport>,
    send_state: Mutex<CipherState>,
    receive_state: Mutex<CipherState>,
    /// Six decimal digits both phones show; derived from the handshake transcript.
    check_number: String,
}

fn random_private() -> [u8; 32] {
    let mut k = [0u8; 32];
    rand::rngs::OsRng.try_fill_bytes(&mut k).expect("the system random source must work");
    k
}

fn handshake_frame(body: &[u8]) -> Vec<u8> {
    let mut d = Vec::with_capacity(2 + body.len());
    d.put_u16(body.len() as u16);
    d.extend_from_slice(body);
    d
}

async fn read_handshake_frame(transport: &dyn Transport) -> Result<Vec<u8>, TransferError> {
    let len = transport.receive_exact(2).await?;
    read_handshake_body(transport, &len).await
}

async fn read_handshake_body(transport: &dyn Transport, len: &[u8]) -> Result<Vec<u8>, TransferError> {
    let len = (usize::from(len[0]) << 8) | usize::from(len[1]);
    if !(48..=256).contains(&len) {
        return Err(TransferError::HandshakeFailed);
    }
    transport.receive_exact(len).await
}

impl SecureChannel {
    fn new(transport: Arc<dyn Transport>, outcome: Outcome) -> Self {
        let check_number = noise::check_number(&outcome.handshake_hash);
        Self {
            transport,
            send_state: Mutex::new(outcome.send),
            receive_state: Mutex::new(outcome.receive),
            check_number,
        }
    }

    pub fn check_number(&self) -> &str {
        &self.check_number
    }

    /// Old phone: send the first handshake message, read the reply. `ephemeral` is random unless given (golden vectors only).
    pub async fn initiate(
        transport: Arc<dyn Transport>,
        responder_static: &[u8; 32],
        code: &[u8; 32],
        service_name: &str,
        ephemeral: Option<[u8; 32]>,
    ) -> Result<SecureChannel, TransferError> {
        let prologue = noise::prologue(service_name, code);
        let mut eph = ephemeral.unwrap_or_else(random_private);
        let first = noise::initiator_start(responder_static, code, &prologue, eph);
        eph.zeroize();
        let first = first?;
        transport.send(&handshake_frame(&first.message)).await?;
        let reply = read_handshake_frame(&*transport).await?;
        let outcome = noise::initiator_finish(first, &reply).map_err(|_| TransferError::HandshakeFailed)?;
        Ok(SecureChannel::new(transport, outcome))
    }

    /// New phone: read the first message, answer, and be ready. A failed handshake (wrong code, wrong service, garbage) ends
    /// the connection at once; the other side learns nothing but "closed".
    pub async fn respond(
        transport: Arc<dyn Transport>,
        static_private: &[u8; 32],
        code: &[u8; 32],
        service_name: &str,
        ephemeral: Option<[u8; 32]>,
    ) -> Result<SecureChannel, TransferError> {
        Self::respond_inner(transport, static_private, code, service_name, ephemeral, None).await
    }

    /// [`SecureChannel::respond`] with a deadline for the first bytes of the connection. The real initiator sends its first
    /// message right after connecting, so a peer that stays silent is only holding a handshake slot; it fails like any other
    /// failed handshake.
    pub async fn respond_with_first_byte_timeout(
        transport: Arc<dyn Transport>,
        static_private: &[u8; 32],
        code: &[u8; 32],
        service_name: &str,
        ephemeral: Option<[u8; 32]>,
        first_byte_timeout: Duration,
    ) -> Result<SecureChannel, TransferError> {
        Self::respond_inner(transport, static_private, code, service_name, ephemeral, Some(first_byte_timeout)).await
    }

    async fn respond_inner(
        transport: Arc<dyn Transport>,
        static_private: &[u8; 32],
        code: &[u8; 32],
        service_name: &str,
        ephemeral: Option<[u8; 32]>,
        first_byte_timeout: Option<Duration>,
    ) -> Result<SecureChannel, TransferError> {
        let prologue = noise::prologue(service_name, code);
        let mut eph = ephemeral.unwrap_or_else(random_private);
        let accepted = async {
            let message = match first_byte_timeout {
                None => read_handshake_frame(&*transport).await?,
                Some(limit) => {
                    // Only the length prefix is held to the short deadline; the rest of the handshake runs under the caller's
                    // overall timeout.
                    let len = tokio::time::timeout(limit, transport.receive_exact(2)).await.map_err(|_| TransferError::HandshakeFailed)??;
                    read_handshake_body(&*transport, &len).await?
                }
            };
            noise::responder_accept(&message, static_private, code, &prologue, eph)
        }
        .await;
        eph.zeroize();
        let (reply, outcome) = match accepted {
            Ok(v) => v,
            Err(_) => {
                transport.close();
                return Err(TransferError::HandshakeFailed);
            }
        };
        transport.send(&handshake_frame(&reply)).await?;
        Ok(SecureChannel::new(transport, outcome))
    }

    pub async fn send(&self, frame: &TransferFrame) -> Result<(), TransferError> {
        // Sealing and sending under one lock: the counter order is the wire order.
        let mut st = self.send_state.lock().await;
        let sealed = st.seal(&frame.encode());
        if sealed.len() > MAXIMUM_CIPHERTEXT {
            return Err(TransferError::FrameTooLarge);
        }
        let mut wire = Vec::with_capacity(4 + sealed.len());
        wire.put_u32(sealed.len() as u32);
        wire.extend_from_slice(&sealed);
        self.transport.send(&wire).await
    }

    pub async fn receive(&self) -> Result<TransferFrame, TransferError> {
        let mut st = self.receive_state.lock().await;
        let len = self.transport.receive_exact(4).await?;
        let len = u32::from_be_bytes([len[0], len[1], len[2], len[3]]) as usize;
        if len <= 16 || len > MAXIMUM_CIPHERTEXT {
            return Err(TransferError::FrameTooLarge);
        }
        let sealed = self.transport.receive_exact(len).await?;
        let plain = st.open(&sealed)?;
        TransferFrame::decode(&plain)
    }

    pub fn close(&self) {
        self.transport.close();
    }
}
