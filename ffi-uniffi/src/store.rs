//! Methods of `PizziniStore`, one per `DeviceStore` capability the C ABI offers.

use zeroize::Zeroizing;

use crate::{
    PqStatus,
    body_to_record, fixed, invalid, DeviceListBody, DeviceListEntry, ListFingerprint, PizziniError,
    PizziniStore, ReceivedMessage,
};
use pizzini_crypto_core::{peer_ref, SealReceiveError};

#[uniffi::export]
impl PizziniStore {
    // ── Identity ─────────────────────────────────────────────────────

    /// The serialized identity key pair (private and public). Keep it in the
    /// Android Keystore wrapped form only (docs/ANDROID.md); wipe your copy.
    pub fn identity_keypair(&self) -> Result<Vec<u8>, PizziniError> {
        Ok(self.lock()?.identity_keypair_bytes())
    }

    /// The 33-byte identity public key.
    pub fn identity_public(&self) -> Result<Vec<u8>, PizziniError> {
        Ok(self.lock()?.identity_public_bytes())
    }

    pub fn registration_id(&self) -> Result<u32, PizziniError> {
        Ok(self.lock()?.registration_id())
    }

    /// Sign `payload` with the identity key, domain-separated:
    /// the signed bytes are `u16_be(len(context_tag)) || context_tag || payload`.
    /// `context_tag` must be 1 to 65535 bytes. Verify with `verify_identity_signature`.
    pub fn identity_sign(
        &self,
        context_tag: Vec<u8>,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, PizziniError> {
        use rand::TryRngCore as _;
        if context_tag.is_empty() || context_tag.len() > u16::MAX as usize {
            return Err(invalid("context tag must be 1 to 65535 bytes"));
        }
        let mut signed = Vec::with_capacity(2 + context_tag.len() + payload.len());
        signed.extend_from_slice(&(context_tag.len() as u16).to_be_bytes());
        signed.extend_from_slice(&context_tag);
        signed.extend_from_slice(&payload);
        let kp = self.lock()?.local_identity_keypair();
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let sig = kp
            .private_key()
            .calculate_signature(&signed, &mut rng)
            .map_err(|_| PizziniError::Internal)?;
        Ok(sig.to_vec())
    }

    // ── Bundles and sessions ─────────────────────────────────────────

    /// Mint a pre-key bundle (one-time pre-key, signed pre-key, ML-KEM-1024
    /// pre-key, delivery-token verify key) for this device.
    pub fn publish_bundle(&self) -> Result<Vec<u8>, PizziniError> {
        Ok(self.lock()?.publish_bundle()?)
    }

    /// Like `publish_bundle`, with the proof of this device's key appended when
    /// `requester` holds our device list (docs/PROTOCOL.md 7.13).
    pub fn publish_bundle_for(&self, requester: Vec<u8>) -> Result<Vec<u8>, PizziniError> {
        Ok(self.lock()?.publish_bundle_for(&requester)?)
    }

    /// PQXDH: start a session with `peer` (33-byte identity, or device-qualified)
    /// from its bundle. The bundle's identity must equal `peer`.
    pub fn initiate_session(&self, peer: Vec<u8>, bundle: Vec<u8>) -> Result<(), PizziniError> {
        Ok(self.lock()?.initiate_session(&peer, &bundle)?)
    }

    /// How a contact stands on the pair key (docs/PROTOCOL.md 11.10): 0 nothing known, 1 exchanging, 2 enforced.
    pub fn pair_status(&self, peer: Vec<u8>) -> Result<u8, PizziniError> {
        Ok(self.lock()?.pair_status(&peer))
    }

    /// Forget the pair key state of a contact (paired again in person, or the contact was deleted).
    pub fn pair_reset(&self, peer: Vec<u8>) -> Result<(), PizziniError> {
        self.lock()?.pair_reset(&peer);
        Ok(())
    }

    /// Make `identity` a known contact (sealed-sender gate) without a session.
    pub fn register_peer(&self, identity: Vec<u8>) -> Result<(), PizziniError> {
        self.lock()?.register_peer(&identity);
        Ok(())
    }

    /// Forget a contact and every session, sender key and gate entry of it.
    pub fn forget_peer(&self, peer: Vec<u8>) -> Result<(), PizziniError> {
        self.lock()?.forget_peer(&peer);
        Ok(())
    }

    // ── Sealed sender ────────────────────────────────────────────────

    /// The sender certificate (debug surface; `seal_send` mints it by itself).
    pub fn ensure_sender_certificate(&self) -> Result<Vec<u8>, PizziniError> {
        Ok(self.lock()?.ensure_sender_certificate()?)
    }

    /// Encrypt `plaintext` for `peer` (ratchet step) and seal it. The 16-byte
    /// `message_id` rides inside the envelope so the receiver dedups before it
    /// advances the ratchet. The plaintext is bucket-padded on the wire.
    pub fn seal_send(
        &self,
        peer: Vec<u8>,
        message_id: Vec<u8>,
        plaintext: Vec<u8>,
    ) -> Result<Vec<u8>, PizziniError> {
        let plaintext = Zeroizing::new(plaintext);
        let id: [u8; 16] = fixed(&message_id, "message id")?;
        Ok(self.lock()?.seal_send(&peer, &id, &plaintext)?)
    }

    /// Open a sealed envelope. Errors: `BadSignature` (forged certificate or
    /// unknown sender), `DeviceGate`, `Ratchet { sender }` (verified sender,
    /// undecryptable inner message: answer with a session refresh), `Protocol`.
    pub fn seal_receive(&self, sealed: Vec<u8>) -> Result<ReceivedMessage, PizziniError> {
        match self.lock()?.seal_receive(&sealed) {
            Ok(r) => Ok(ReceivedMessage {
                sender: r.sender_ref(),
                message_id: r.message_id.to_vec(),
                plaintext: r.plaintext,
                is_duplicate: r.is_duplicate,
                was_prekey: r.was_prekey,
            }),
            Err(SealReceiveError::BadSignature(_) | SealReceiveError::CertificateExpired) => Err(PizziniError::BadSignature),
            Err(SealReceiveError::UnknownDevice) | Err(SealReceiveError::DeviceProof) => {
                Err(PizziniError::DeviceGate)
            }
            Err(SealReceiveError::Internal(_)) => Err(PizziniError::Protocol),
            Err(SealReceiveError::Ratchet {
                sender,
                sender_device,
                ..
            }) => Err(PizziniError::Ratchet {
                sender: peer_ref(&sender, sender_device),
            }),
            Err(SealReceiveError::SessionReplacement { sender, sender_device }) => Err(PizziniError::SessionReplacement {
                sender: peer_ref(&sender, sender_device),
            }),
        }
    }

    /// Keep the host's encoding of the held frames (session replacement guard) in the snapshot.
    pub fn set_held_replacements(&self, blob: Vec<u8>) -> Result<(), PizziniError> {
        if self.lock()?.set_held_replacements(&blob) { Ok(()) } else { Err(invalid("held frames too large")) }
    }

    pub fn held_replacements(&self) -> Result<Vec<u8>, PizziniError> {
        Ok(self.lock()?.held_replacements().to_vec())
    }

    /// The user accepted the held new session of `peer` (device qualified reference): the next replacement from it
    /// is committed, once, within ten minutes. Feed the held frames through `seal_receive` again.
    pub fn accept_session_replacement(&self, peer: Vec<u8>) -> Result<(), PizziniError> {
        self.lock()?.accept_session_replacement(&peer);
        Ok(())
    }

    /// The identity an envelope claims to come from, read without touching any state.
    pub fn peek_sealed_sender(&self, sealed: Vec<u8>) -> Result<Option<Vec<u8>>, PizziniError> {
        Ok(self.lock()?.peek_sealed_sender(&sealed))
    }

    // ── Delivery tokens ──────────────────────────────────────────────

    /// The 33-byte key a peer verifies our delivery tokens with.
    pub fn delivery_token_verify_key(&self) -> Result<Vec<u8>, PizziniError> {
        Ok(self.lock()?.delivery_token_verify_key_bytes()?)
    }

    /// Mint one 84-byte delivery token (nonce, expiry, XEd25519 signature).
    pub fn mint_delivery_token(&self) -> Result<Vec<u8>, PizziniError> {
        Ok(self.lock()?.mint_delivery_token()?.to_vec())
    }

    // ── Groups (libsignal Sender Keys) ───────────────────────────────

    /// Create (or reuse) our sender-key chain for the 16-byte `distribution_id`
    /// and return the distribution message to send 1:1 to every member.
    pub fn sender_key_distribution_create(
        &self,
        distribution_id: Vec<u8>,
    ) -> Result<Vec<u8>, PizziniError> {
        let id: [u8; 16] = fixed(&distribution_id, "distribution id")?;
        Ok(self.lock()?.sender_key_distribution_create(id)?)
    }

    /// Process a member's distribution message; returns its distribution id.
    pub fn sender_key_distribution_process(
        &self,
        sender: Vec<u8>,
        distribution_message: Vec<u8>,
    ) -> Result<Vec<u8>, PizziniError> {
        Ok(self
            .lock()?
            .sender_key_distribution_process(&sender, &distribution_message)?
            .to_vec())
    }

    /// Encrypt once for the whole group; the result goes into one sealed
    /// envelope per member.
    pub fn group_encrypt(
        &self,
        distribution_id: Vec<u8>,
        plaintext: Vec<u8>,
    ) -> Result<Vec<u8>, PizziniError> {
        let plaintext = Zeroizing::new(plaintext);
        let id: [u8; 16] = fixed(&distribution_id, "distribution id")?;
        Ok(self.lock()?.group_encrypt(id, &plaintext)?)
    }

    pub fn group_decrypt(
        &self,
        sender: Vec<u8>,
        ciphertext: Vec<u8>,
    ) -> Result<Vec<u8>, PizziniError> {
        Ok(self.lock()?.group_decrypt(&sender, &ciphertext)?)
    }

    // ── Snapshots ────────────────────────────────────────────────────

    /// The whole store as a versioned blob (device-local persistence; includes
    /// this device's own device key). Encrypt it at rest.
    pub fn snapshot(&self) -> Result<Vec<u8>, PizziniError> {
        Ok(self.lock()?.serialize()?)
    }

    /// The blob that may leave this device (backup, device transfer): the same
    /// without this device's own device key.
    pub fn snapshot_export(&self) -> Result<Vec<u8>, PizziniError> {
        Ok(self.lock()?.serialize_export()?)
    }

    // ── Devices and device lists ─────────────────────────────────────

    pub fn local_device(&self) -> Result<u8, PizziniError> {
        Ok(self.lock()?.local_device())
    }

    pub fn set_local_device(&self, device: u8) -> Result<(), PizziniError> {
        Ok(self.lock()?.set_local_device(device)?)
    }

    /// Replace the receive gate of `identity` (see `DeviceStore::set_peer_devices`).
    pub fn set_peer_devices(
        &self,
        identity: Vec<u8>,
        devices: Vec<u8>,
    ) -> Result<(), PizziniError> {
        Ok(self.lock()?.set_peer_devices(&identity, &devices)?)
    }

    pub fn peer_devices(&self, identity: Vec<u8>) -> Result<Vec<u8>, PizziniError> {
        Ok(self.lock()?.peer_devices(&identity))
    }

    /// This device's own public device key (33 bytes).
    pub fn device_public(&self) -> Result<Vec<u8>, PizziniError> {
        Ok(self.lock()?.device_public_bytes())
    }

    /// This device's private device key, for the platform key store.
    pub fn device_private(&self) -> Result<Vec<u8>, PizziniError> {
        Ok(self.lock()?.device_private_bytes())
    }

    pub fn set_device_private(&self, private_key: Vec<u8>) -> Result<(), PizziniError> {
        let private_key = Zeroizing::new(private_key);
        Ok(self.lock()?.set_device_private(&private_key)?)
    }

    /// Sign `message` with this device's key (HELLO proof, docs/PROTOCOL.md 7.13.2).
    pub fn device_sign(&self, message: Vec<u8>) -> Result<Vec<u8>, PizziniError> {
        Ok(self.lock()?.device_sign(&message)?)
    }

    /// The account's list public key, if this store holds the list key.
    pub fn list_public(&self) -> Result<Option<Vec<u8>>, PizziniError> {
        Ok(self.lock()?.list_public_bytes())
    }

    pub fn holds_list_key(&self) -> Result<bool, PizziniError> {
        Ok(self.lock()?.holds_list_key())
    }

    /// Make the list key (device 1 only, never as a side effect of loading).
    /// False if a key exists or this is not device 1.
    pub fn generate_list_key(&self) -> Result<bool, PizziniError> {
        Ok(self.lock()?.generate_list_key())
    }

    pub fn next_list_counter(&self, now_secs: u64) -> Result<u32, PizziniError> {
        Ok(self.lock()?.next_list_counter(now_secs))
    }

    /// Sign a device list (device 1 holding the list key only). Device 1 of
    /// `entries` must carry this device's own key.
    pub fn sign_device_list(
        &self,
        counter: u32,
        entries: Vec<DeviceListEntry>,
    ) -> Result<Vec<u8>, PizziniError> {
        let entries: Vec<(u8, u64, Vec<u8>)> = entries
            .into_iter()
            .map(|e| (e.id, e.added_at, e.device_public))
            .collect();
        Ok(self.lock()?.sign_device_list(counter, &entries)?)
    }

    /// Verify and adopt a signed list of `owner` (a contact or ourselves): both
    /// signatures, list key pinned on first use, counter strictly newer and at
    /// most two days ahead of `now_secs`. Errors: `BadSignature`, `ListStale`,
    /// `ListKeyMismatch`, `ListFuture`, `InvalidArgument`.
    pub fn apply_device_list(
        &self,
        owner: Vec<u8>,
        signed: Vec<u8>,
        now_secs: u64,
    ) -> Result<DeviceListBody, PizziniError> {
        Ok(body_to_record(
            self.lock()?.apply_device_list(&owner, &signed, now_secs)?,
        ))
    }

    pub fn peer_list_counter(&self, identity: Vec<u8>) -> Result<Option<u32>, PizziniError> {
        Ok(self.lock()?.peer_list_counter(&identity))
    }

    /// The newest accepted signed list of `identity`, exactly as accepted.
    pub fn peer_list_wire(&self, identity: Vec<u8>) -> Result<Option<Vec<u8>>, PizziniError> {
        Ok(self.lock()?.peer_list(&identity).map(|l| l.wire.clone()))
    }

    pub fn peer_understands_device_keys(&self, identity: Vec<u8>) -> Result<bool, PizziniError> {
        Ok(self.lock()?.peer_understands_device_keys(&identity))
    }

    pub fn own_device_key_listed(&self) -> Result<bool, PizziniError> {
        Ok(self.lock()?.own_device_key_listed())
    }

    /// Pin the list-key fingerprint of a contact card (16 bytes). False if one
    /// is pinned already or a list is accepted under another key.
    pub fn pin_list_fingerprint(
        &self,
        identity: Vec<u8>,
        fingerprint: Vec<u8>,
    ) -> Result<bool, PizziniError> {
        let fp: [u8; 16] = fixed(&fingerprint, "list key fingerprint")?;
        Ok(self.lock()?.pin_list_fingerprint(&identity, &fp))
    }

    pub fn list_fingerprint(
        &self,
        identity: Vec<u8>,
    ) -> Result<Option<ListFingerprint>, PizziniError> {
        Ok(self
            .lock()?
            .list_fingerprint(&identity)
            .map(|(fp, pinned)| ListFingerprint {
                fingerprint: fp.to_vec(),
                pinned,
            }))
    }

    // ───── post-quantum identity (docs/PROTOCOL.md 11.11) ─────

    /// Forget a contact's post-quantum state (the contact was deleted).
    pub fn pq_reset(&self, peer: Vec<u8>) -> Result<(), PizziniError> {
        self.lock()?.pq_reset(&peer);
        Ok(())
    }

    /// True once per contact, the first time the safety number can be version 2: tell the user why it changed.
    pub fn take_safety_number_upgrade(&self, identity: Vec<u8>) -> Result<bool, PizziniError> {
        Ok(self.lock()?.take_safety_number_upgrade(&identity))
    }

    pub fn holds_pq_identity(&self) -> Result<bool, PizziniError> {
        Ok(self.lock()?.holds_pq_identity())
    }

    /// Make the post-quantum identity of this primary if it has none. Never called implicitly.
    pub fn generate_pq_identity(&self) -> Result<bool, PizziniError> {
        Ok(self.lock()?.generate_pq_identity())
    }

    /// Our fingerprint `F` (32 bytes) for the card and safety number v2.
    pub fn own_pq_fingerprint(&self) -> Result<Option<Vec<u8>>, PizziniError> {
        Ok(self.lock()?.own_pq_fingerprint().map(|f| f.to_vec()))
    }

    /// Pin the fingerprint of a scanned card for a contact. True if the pin is new or changed.
    pub fn pin_pq_fingerprint(&self, identity: Vec<u8>, fingerprint: Vec<u8>) -> Result<bool, PizziniError> {
        let fp: [u8; 32] = fixed(&fingerprint, "post-quantum fingerprint")?;
        Ok(self.lock()?.pin_pq_fingerprint(&identity, &fp))
    }

    pub fn pq_status(&self, identity: Vec<u8>) -> Result<PqStatus, PizziniError> {
        let s = self.lock()?;
        Ok(PqStatus {
            status: s.pq_status(&identity),
            required: s.pq_required(&identity),
            from_card: s.pq_pinned_from_card(&identity),
            fingerprint: s.pq_fingerprint_of(&identity).map(|f| f.to_vec()).unwrap_or_default(),
        })
    }

    /// The two fingerprints safety number v2 needs, `own || theirs`, or empty while either side has none.
    pub fn safety_number_fingerprints(&self, identity: Vec<u8>) -> Result<Vec<u8>, PizziniError> {
        Ok(self.lock()?.safety_number_fingerprints(&identity).map(|(a, b)| [a, b].concat()).unwrap_or_default())
    }

    pub fn accept_pq_certificate(&self, identity: Vec<u8>, certificate: Vec<u8>) -> Result<bool, PizziniError> {
        Ok(self.lock()?.accept_pq_certificate(&identity, &certificate))
    }

    pub fn own_pq_certificate(&self) -> Result<Option<Vec<u8>>, PizziniError> {
        Ok(self.lock()?.pq_certificate())
    }

    // ───── post-quantum device lists and device keys (docs/PROTOCOL.md 11.12) ─────

    /// True if this store holds `Q_list`, the account's post-quantum list key (device 1 only).
    pub fn holds_pq_list_key(&self) -> Result<bool, PizziniError> {
        Ok(self.lock()?.holds_pq_list_key())
    }

    /// Make `Q_list` if this primary has none. Never called implicitly.
    pub fn generate_pq_list_key(&self) -> Result<bool, PizziniError> {
        Ok(self.lock()?.generate_pq_list_key())
    }

    /// 0: no attestation of this contact's device list seen, 1: it announced support, 2: an attestation is pinned.
    pub fn pq_list_status(&self, identity: Vec<u8>) -> Result<u8, PizziniError> {
        Ok(self.lock()?.pq_list_status(&identity))
    }

    pub fn own_list_fingerprint(&self) -> Result<Option<Vec<u8>>, PizziniError> {
        Ok(self.lock()?.own_list_fingerprint().map(|f| f.to_vec()))
    }

    /// The lowest device id not in `in_use` and never assigned before.
    pub fn next_free_device_id(&self, in_use: Vec<u8>) -> Result<Option<u8>, PizziniError> {
        Ok(self.lock()?.next_free_device_id(&in_use))
    }

    pub fn mark_device_assigned(&self, id: u8) -> Result<(), PizziniError> {
        self.lock()?.mark_device_assigned(id);
        Ok(())
    }

    pub fn device_id_ever_assigned(&self, id: u8) -> Result<bool, PizziniError> {
        Ok(self.lock()?.device_id_ever_assigned(id))
    }

    pub fn raise_assigned_watermark(&self, max_id: u8) -> Result<(), PizziniError> {
        self.lock()?.raise_assigned_watermark(max_id);
        Ok(())
    }
}
