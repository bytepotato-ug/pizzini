//! Post-quantum device lists, device keys and group signatures (docs/PROTOCOL.md 11.12). The state lives in `DeviceStore`
//! (`store.rs`); this module holds the rules.

use super::*;
use crate::pq_list::{self, GroupBlock, ListObject};
use sha2::{Digest, Sha256};

/// Envelopes per sibling and process that carry the `Q_dev` registration while the device is not attested.
const PQ_REG_TIMES: u8 = 4;
/// Envelopes per peer and process that carry the capability record 9.
const PQ3_MARKER_TIMES: u8 = 16;
const MAX_STAGED: usize = 8;

pub(super) struct ListState {
    pq_lists: Vec<PqListPeer>,
    pq_staged: Vec<PqStaged>,
    pq_pending: Vec<(Vec<u8>, Vec<u8>)>,
    peer_lists: Vec<PeerList>,
    device_gate: Vec<(Vec<u8>, Vec<u8>)>,
}

impl DeviceStore {
    // ───── keys ────────────────────────────────────────────────────────────────────────────────────────────────

    pub fn holds_pq_list_key(&self) -> bool {
        self.pq_list_seed.is_some()
    }

    /// Make `Q_list` (device 1 only, with a `Q_id`). Called by the host on purpose, never by loading a store: a restore
    /// that made a new key silently would lock the account out of every contact that pinned the old one.
    pub fn generate_pq_list_key(&mut self) -> bool {
        if self.pq_list_seed.is_some() || self.local_device != DEVICE_ID || self.pq_seed.is_none() || self.emulate_no_pq_list {
            return false;
        }
        self.pq_list_seed = Some(crate::pq::new_seed());
        self.pq_list_created = now_millis();
        true
    }

    /// Use a key that stays outside this process for `Q_dev` (a Secure Enclave key). Not persisted: the host registers it again
    /// after every load. `None` goes back to the software key.
    pub fn set_pq_device_signer(&mut self, signer: Option<std::sync::Arc<dyn PqDeviceSigner>>) {
        self.pq_dev_ext = signer;
    }

    /// Our `Q_dev` public key (1,952 bytes).
    pub fn own_pq_device_public(&self) -> Option<Vec<u8>> {
        if let Some(e) = &self.pq_dev_ext {
            let pk = e.public_key();
            return (pk.len() == crate::pq::PK_LEN).then_some(pk);
        }
        self.pq_dev_seed.as_ref().map(crate::pq::public_key)
    }

    fn pq_dev_sign(&self, message: &[u8], context: &[u8]) -> Option<Vec<u8>> {
        if let Some(e) = &self.pq_dev_ext {
            let sig = e.sign(message, context)?;
            return (sig.len() == crate::pq::SIG_LEN).then_some(sig);
        }
        crate::pq::sign(self.pq_dev_seed.as_ref()?, message, context)
    }

    fn own_dev_hash(&self) -> [u8; 32] {
        self.own_pq_device_public().map_or([0u8; 32], |pk| pq_list::dev_hash(&pk))
    }

    /// Do we take part in post-quantum device lists at all (not an emulated older app, with a `Q_id`)?
    pub fn pq_lists_enabled(&self) -> bool {
        !self.emulate_no_pq_list && !self.emulate_legacy && self.pq_seed.is_some()
    }

    /// Tests only: behave like an app of phase 2 (no attestation, no device proof, no capability record).
    #[doc(hidden)]
    pub fn emulate_app_without_pq_lists(&mut self, on: bool) {
        self.emulate_no_pq_list = on;
    }

    // ───── lookups ─────────────────────────────────────────────────────────────────────────────────────────────

    fn pq_list_entry(&self, identity: &[u8]) -> Option<&PqListPeer> {
        self.pq_lists.iter().find(|e| e.identity.as_slice() == identity)
    }

    fn set_pq_list_entry(&mut self, entry: PqListPeer) {
        match self.pq_lists.iter().position(|e| e.identity == entry.identity) {
            Some(i) => self.pq_lists[i] = entry,
            None => {
                // Callers reserve capacity before accepting the list. Never evict an existing trust pin.
                debug_assert!(self.pq_lists.len() < MAX_PQ_PEERS);
                self.pq_lists.push(entry);
            }
        }
    }

    /// The verified `Q_id` public key and fingerprint of `identity` (ours from the seed).
    fn permits_pq_list_update(
        pin: &PqListPeer,
        counter: u32,
        digest: &[u8; 32],
        devices: &[(u8, [u8; 32])],
    ) -> bool {
        counter > pin.counter
            || (counter == pin.counter
                && digest == &pin.list_digest
                && devices.len() == pin.devices.len()
                && pin.devices.iter().zip(devices).all(|((old_id, old_hash), (id, hash))| {
                    old_id == id && (*old_hash == [0; 32] || old_hash == hash)
                }))
    }

    fn pq_id_for(&self, identity: &[u8]) -> Option<(Vec<u8>, [u8; 32])> {
        if identity == self.identity_public_bytes().as_slice() {
            return self.pq_own().cloned();
        }
        let p = self.pq_peer(identity)?;
        Some((p.pk.clone()?, p.fp?))
    }

    /// Once an attestation is pinned, its owner needs an attested list. This includes a restored primary's
    /// own account. The primary may still apply an exact list it authored locally while holding the pinned key.
    pub fn pq_list_required(&self, owner: &[u8]) -> bool {
        !self.emulate_no_pq_list && self.pq_list_entry(owner).is_some()
    }

    fn pq_list_has_capacity_for(&self, owner: &[u8]) -> bool {
        self.pq_list_entry(owner).is_some() || self.pq_lists.len() < MAX_PQ_PEERS
    }

    fn locally_authored_own_list(&self, owner: &[u8], digest: &[u8; 32]) -> bool {
        if self.local_device != DEVICE_ID || owner != self.identity_public_bytes().as_slice() || !self.pq_lists_enabled() {
            return false;
        }
        let Some(seed) = &self.pq_list_seed else { return false };
        let Some(pin) = self.pq_list_entry(owner) else { return false };
        if !self.locally_signed_lists.lock().is_ok_and(|authored| authored.contains(digest)) {
            return false;
        }
        crate::pq::public_key(seed) == pin.qlist_pk
    }

    /// The contact announced post-quantum device lists, or its attestation verified.
    pub fn pq_list_capable(&self, identity: &[u8]) -> bool {
        let (identity, _) = split_peer(identity);
        self.pq_peer(identity).is_some_and(|p| p.cap3) || self.pq_list_entry(identity).is_some()
    }

    /// 0: no attestation seen, 1: the contact announced support, 2: an attestation is pinned (device lists are required to carry one).
    pub fn pq_list_status(&self, identity: &[u8]) -> u8 {
        let (identity, _) = split_peer(identity);
        if self.pq_list_entry(identity).is_some() {
            2
        } else if self.pq_peer(identity).is_some_and(|p| p.cap3) {
            1
        } else {
            0
        }
    }

    /// The devices the newest attestation of `identity` names, with the hash of each one's `Q_dev` (all zero: no `Q_dev`).
    pub fn pq_list_devices(&self, identity: &[u8]) -> Vec<(u8, [u8; 32])> {
        let (identity, _) = split_peer(identity);
        self.pq_list_entry(identity).map(|e| e.devices.clone()).unwrap_or_default()
    }

    /// The pinned `Q_list` public key of `identity`.
    pub fn pq_list_public_of(&self, identity: &[u8]) -> Option<Vec<u8>> {
        let (identity, _) = split_peer(identity);
        self.pq_list_entry(identity).map(|e| e.qlist_pk.clone())
    }

    /// Fingerprint of `Q_list` as shown next to the safety number: `SHA-256` of the key, 32 bytes.
    pub fn pq_list_fingerprint(&self, identity: &[u8]) -> Option<[u8; 32]> {
        self.pq_list_public_of(identity).map(|pk| Sha256::digest(&pk).into())
    }

    // ───── signing the attestation (device 1) ──────────────────────────────────────────────────────────────────

    fn own_expected_devices(&self, list_devices: &[(u8, Vec<u8>)]) -> Vec<(u8, [u8; 32])> {
        list_devices
            .iter()
            .map(|(id, _)| {
                let h = if *id == DEVICE_ID {
                    self.own_dev_hash()
                } else {
                    self.pq_dev_regs.iter().find(|(i, _)| i == id).map_or([0u8; 32], |(_, pk)| pq_list::dev_hash(pk))
                };
                (*id, h)
            })
            .collect()
    }

    /// Attest `list_wire` (a list this device signed, device 1 only): the object the host sends as inner kind 0x18 next to the
    /// classical list. Remembers it as our own attestation.
    pub fn sign_pq_attestation(&mut self, list_wire: &[u8]) -> Option<Vec<u8>> {
        self.attest(list_wire, true)
    }

    /// The attestation of a list we have not published yet (the list a device being linked is given), without remembering it as
    /// ours: if the linking is never completed nothing of it is left behind.
    pub fn pq_attestation_for_provisioning(&mut self, list_wire: &[u8]) -> Option<Vec<u8>> {
        self.attest(list_wire, false)
    }

    fn attest(&mut self, list_wire: &[u8], commit: bool) -> Option<Vec<u8>> {
        if !self.pq_lists_enabled() || self.local_device != DEVICE_ID {
            return None;
        }
        let seed = self.pq_list_seed?;
        let qid_seed = self.pq_seed?;
        let own = self.identity_public_bytes();
        let list = crate::device_list::verify_signed(&own, list_wire, MAX_DEVICES).ok()?;
        if !self.pq_list_has_capacity_for(&own) {
            return None;
        }
        let qlist_pk = crate::pq::public_key(&seed);
        if self.pq_list_entry(&own).is_some_and(|pin| pin.qlist_pk != qlist_pk) {
            return None;
        }
        let digest = pq_list::list_digest(list_wire);
        if commit && list.body.entries[0].device_pub != self.device_public_bytes() {
            return None;
        }
        let fp = self.own_pq_fingerprint()?;
        let entries: Vec<(u8, Vec<u8>)> = list.body.entries.iter().map(|e| (e.id, e.device_pub.clone())).collect();
        let devices = self.own_expected_devices(&entries);
        if commit {
            if self.pq_list_entry(&own).is_some_and(|pin| {
                !Self::permits_pq_list_update(pin, list.body.counter, &digest, &devices)
            }) {
                return None;
            }
            self.pq_dev_regs.retain(|(id, _)| entries.iter().any(|(i, _)| i == id));
        }
        let lc_sig = crate::pq::sign(&qid_seed, &pq_list::listkey_input(&fp, &own, &qlist_pk), pq_list::CTX_LISTKEY)?;
        let att_sig = crate::pq::sign(&seed, &pq_list::att_input(&fp, &own, list_wire, &devices), pq_list::CTX_LIST)?;
        let object = ListObject { list_wire: list_wire.to_vec(), devices: devices.clone(), qlist_pk: qlist_pk.clone(), lc_sig, att_sig }.encode();
        if commit {
            self.set_pq_list_entry(PqListPeer { identity: own, qlist_pk, counter: list.body.counter, devices, list_digest: pq_list::list_digest(list_wire) });
            self.pq_own_obj = Some((pq_list::list_digest(list_wire), object.clone()));
        }
        Some(object)
    }

    /// The attestation of our current own list, signed again if we hold none in memory (a restart).
    pub fn own_pq_attestation(&mut self) -> Option<Vec<u8>> {
        let own = self.identity_public_bytes();
        let wire = self.peer_list(&own)?.wire.clone();
        if let Some((d, o)) = &self.pq_own_obj {
            if *d == pq_list::list_digest(&wire) && !self.own_pq_attestation_stale() {
                return Some(o.clone());
            }
        }
        self.sign_pq_attestation(&wire)
    }

    /// Device 1 holds `Q_list` and its newest attestation does not match the list and the keys we know now (a `Q_dev` was
    /// registered or changed, a list was signed without one): the host signs a new list and sends both.
    pub fn own_pq_attestation_stale(&self) -> bool {
        if !self.pq_lists_enabled() || self.local_device != DEVICE_ID {
            return false;
        }
        let Some(seed) = &self.pq_list_seed else { return false };
        let own = self.identity_public_bytes();
        let Some(list) = self.peer_list(&own) else { return false };
        match self.pq_list_entry(&own) {
            None => true,
            Some(e) => {
                e.list_digest != pq_list::list_digest(&list.wire)
                    || e.devices != self.own_expected_devices(&list.devices)
                    || e.qlist_pk != crate::pq::public_key(seed)
            }
        }
    }

    /// The attestation to send `identity` as inner kind 0x18, once per own list counter, only to a contact that announced
    /// support (an older app would show an unknown message type). Device 1 only. The host calls it whenever it sends a list
    /// and whenever a contact announces itself; `forget_pq_list_object_sent` after a send that could not be made.
    pub fn pq_list_object_for_delivery(&mut self, identity: &[u8]) -> Option<Vec<u8>> {
        let (identity, _) = split_peer(identity);
        if !self.pq_lists_enabled() || self.local_device != DEVICE_ID || !self.pq_peer(identity).is_some_and(|p| p.cap3) {
            return None;
        }
        let own = self.identity_public_bytes();
        let counter = self.peer_list(&own)?.counter;
        if self.pq_obj_sent.iter().any(|(i, c)| i.as_slice() == identity && *c == counter) {
            return None;
        }
        let object = self.own_pq_attestation()?;
        match self.pq_obj_sent.iter().position(|(i, _)| i.as_slice() == identity) {
            Some(i) => self.pq_obj_sent[i].1 = counter,
            None => {
                if self.pq_obj_sent.len() >= MAX_PQ_PEERS {
                    self.pq_obj_sent.remove(0);
                }
                self.pq_obj_sent.push((identity.to_vec(), counter));
            }
        }
        Some(object)
    }

    pub fn forget_pq_list_object_sent(&mut self, identity: &[u8]) {
        let (identity, _) = split_peer(identity);
        self.pq_obj_sent.retain(|(i, _)| i.as_slice() != identity);
    }

    /// The attestations we hold, for a linked device being provisioned (it pins `Q_list` of every contact and of our account).
    pub fn share_pq_lists_with(&self, other: &mut DeviceStore) {
        other.pq_lists = self.pq_lists.clone();
    }

    // ───── receiving an attestation ────────────────────────────────────────────────────────────────────────────

    /// Verify an attestation object of `owner` (a contact or our own account) and hold it until the
    /// classical list it carries is adopted by `apply_device_list`, which then pins it. Returns the classical list. If that list
    /// is the one we already hold, the attestation is committed at once (a `Q_dev` changed, nothing else).
    ///
    /// Checked, in this order: the owner's certificate is known; `Q_id` bound this `Q_list` (so whoever pinned `F`, from a card,
    /// has pinned `Q_list` too); it is the `Q_list` pinned before; `Q_list` signed the attestation; the classical list verifies
    /// (identity and list signatures, its list key pinned as for any list); the attested devices are exactly the listed ones; the
    /// list is not older than the one attested before.
    pub fn stage_pq_device_list(&mut self, owner: &[u8], object: &[u8], now_secs: u64) -> Result<Vec<u8>, PqListError> {
        if !self.pq_lists_enabled() {
            return Err(PqListError::Disabled);
        }
        let own = self.identity_public_bytes();
        let is_own = owner == own.as_slice();
        if !is_own && !ct_peer_contains(&self.peers, owner) {
            return Err(PqListError::UnknownOwner);
        }
        if !self.pq_list_has_capacity_for(owner) {
            return Err(PqListError::Capacity);
        }
        let obj = ListObject::decode(object).ok_or(PqListError::Malformed)?;
        let Some((qid_pk, fp)) = self.pq_id_for(owner) else {
            // Keep it: the certificate may be on its way (a second relay is faster). `take_pending_pq_list` hands it back.
            self.pq_pending.retain(|(o, _)| o.as_slice() != owner);
            if self.pq_pending.len() >= MAX_STAGED {
                self.pq_pending.remove(0);
            }
            self.pq_pending.push((owner.to_vec(), object.to_vec()));
            return Err(PqListError::NeedsCertificate);
        };
        if !crate::pq::verify(&qid_pk, &pq_list::listkey_input(&fp, owner, &obj.qlist_pk), pq_list::CTX_LISTKEY, &obj.lc_sig) {
            return Err(PqListError::BadBinding);
        }
        let held = self.pq_list_entry(owner).cloned();
        if held.as_ref().is_some_and(|h| h.qlist_pk != obj.qlist_pk) {
            return Err(PqListError::KeyMismatch);
        }
        if !crate::pq::verify(&obj.qlist_pk, &pq_list::att_input(&fp, owner, &obj.list_wire, &obj.devices), pq_list::CTX_LIST, &obj.att_sig) {
            return Err(PqListError::BadSignature);
        }
        let list = crate::device_list::verify_signed(owner, &obj.list_wire, MAX_DEVICES).map_err(PqListError::List)?;
        let ids: Vec<u8> = list.body.entries.iter().map(|e| e.id).collect();
        if ids != obj.devices.iter().map(|(i, _)| *i).collect::<Vec<_>>() {
            return Err(PqListError::DeviceSetMismatch);
        }
        let counter = list.body.counter;
        if counter as u64 > now_secs.saturating_add(crate::device_list::MAX_COUNTER_SKEW_SECS) && now_secs > 0 {
            return Err(PqListError::List(crate::device_list::ListError::CounterTooFar));
        }
        let digest = pq_list::list_digest(&obj.list_wire);
        if held.as_ref().is_some_and(|pin| {
            !Self::permits_pq_list_update(pin, counter, &digest, &obj.devices)
        }) {
            return Err(PqListError::Stale);
        }
        let entry = PqListPeer { identity: owner.to_vec(), qlist_pk: obj.qlist_pk.clone(), counter, devices: obj.devices.clone(), list_digest: digest };
        let list_held = self.peer_list(owner).is_some_and(|l| l.wire == obj.list_wire);
        if list_held {
            self.set_pq_list_entry(entry);
            return Ok(obj.list_wire);
        }
        self.pq_staged.retain(|s| s.owner.as_slice() != owner);
        if self.pq_staged.len() >= MAX_STAGED {
            self.pq_staged.remove(0);
        }
        self.pq_staged.push(PqStaged { owner: owner.to_vec(), list_digest: digest, entry });
        Ok(obj.list_wire)
    }

    /// An attestation of `owner` that arrived before its certificate, now that the certificate is known: the host feeds it to
    /// `stage_pq_device_list` again. `None` while the certificate is still missing.
    pub fn take_pending_pq_list(&mut self, owner: &[u8]) -> Option<Vec<u8>> {
        let (owner, _) = split_peer(owner);
        self.pq_id_for(owner)?;
        let i = self.pq_pending.iter().position(|(o, _)| o.as_slice() == owner)?;
        Some(self.pq_pending.remove(i).1)
    }

    /// Called by `apply_device_list`: is this list attested by a staged object, and is that required?
    pub(super) fn pq_gate_list(&self, owner: &[u8], signed: &[u8]) -> Result<Option<usize>, crate::device_list::ListError> {
        let digest = pq_list::list_digest(signed);
        let staged = self.pq_staged.iter().position(|s| s.owner.as_slice() == owner && s.list_digest == digest);
        if staged.is_some() && !self.pq_list_has_capacity_for(owner) {
            // A second staged list may have used the last slot since this one was verified.
            return Err(crate::device_list::ListError::Stale);
        }
        if staged.is_none() && self.pq_list_required(owner) && !self.locally_authored_own_list(owner, &digest) {
            // Quiet on purpose: the attested copy of this very list arrives next to it (or already did).
            return Err(crate::device_list::ListError::Stale);
        }
        Ok(staged)
    }

    pub(super) fn pq_commit_staged(&mut self, index: usize) {
        let st = self.pq_staged.remove(index);
        self.set_pq_list_entry(st.entry);
    }

    /// Forget what we hold of the attestations of `identity` (the contact was deleted, or its `Q_id` was replaced in person).
    pub(super) fn forget_pq_list(&mut self, identity: &[u8]) {
        self.pq_lists.retain(|e| e.identity.as_slice() != identity);
        self.pq_staged.retain(|s| s.owner.as_slice() != identity);
        self.pq_obj_sent.retain(|(i, _)| i.as_slice() != identity);
        self.pq3_marker_attach.retain(|(k, _)| split_peer(k).0 != identity);
    }

    // ───── device proof on a PreKey message (record 10) ────────────────────────────────────────────────────────

    fn pq_dev_hash_for(&self, identity: &[u8], device: u8) -> Option<[u8; 32]> {
        if self.emulate_no_pq_list {
            return None;
        }
        let e = self.pq_list_entry(identity)?;
        e.devices.iter().find(|(i, _)| *i == device).map(|(_, h)| *h).filter(|h| *h != [0u8; 32])
    }

    /// Must a PreKey message from this device carry a `Q_dev` proof? When the attestation we hold names a `Q_dev` for it. A device
    /// the attestation lists without one (an older app linked to the account) is held to the classical proof only.
    pub(super) fn pq_dev_proof_required(&self, identity: &[u8], sender_device: u8) -> bool {
        self.pq_dev_hash_for(identity, sender_device).is_some()
    }

    fn incoming_init_input(&self, fp: &[u8; 32], identity: &[u8], sender_device: u8, inner_bytes: &[u8]) -> Option<Vec<u8>> {
        let ratchet = inner_bytes.get(17..)?;
        let msg = PreKeySignalMessage::try_from(ratchet).ok()?;
        let own = self.identity_public_bytes();
        let base = msg.base_key().serialize();
        let ciphertext: &[u8] = msg.kyber_ciphertext().map_or(&[], |c| &c[..]);
        let facts = crate::pair::InitiationFacts {
            sender_id: identity,
            sender_device,
            recipient_id: &own,
            recipient_device: self.local_device,
            pre_key_id: msg.pre_key_id().map(u32::from),
            signed_pre_key_id: u32::from(msg.signed_pre_key_id()),
            kyber_pre_key_id: msg.kyber_pre_key_id().map(u32::from),
            kyber_ciphertext: ciphertext,
            base_key: &base,
        };
        Some(crate::pq::init_input(fp, &facts))
    }

    /// Does the decrypted PreKey message carry the `Q_dev` proof its sender's attestation demands (or demands none)?
    pub(super) fn pq_dev_init_ok(&self, identity: &[u8], sender_device: u8, inner_bytes: &[u8], d: &Decrypted) -> bool {
        let Some(want) = self.pq_dev_hash_for(identity, sender_device) else { return true };
        let Some((pk, sig)) = d.tail.pq_ext.as_ref().and_then(|e| e.dev_init.as_ref()) else { return false };
        if pq_list::dev_hash(pk) != want {
            return false;
        }
        let Some((_, fp)) = self.pq_id_for(identity) else { return false };
        let Some(input) = self.incoming_init_input(&fp, identity, sender_device, inner_bytes) else { return false };
        crate::pq::verify(pk, &input, pq_list::CTX_DEV_INIT, sig)
    }

    pub(super) fn pq_dev_init_record_for_send(&mut self, peer_addr: &ProtocolAddress, peer_identity: &[u8], peer_device: u8) -> Option<(u8, Vec<u8>)> {
        let own = self.identity_public_bytes();
        if !self.pq_lists_enabled() || peer_identity == own.as_slice() {
            return None;
        }
        let pk = self.own_pq_device_public()?;
        // Device 1 knows who holds its attestation: it hands it only to contacts that announced support, and only a key it names can
        // be checked, so for any other the record would be dead weight. A linked device knows neither (it may not have seen the
        // attestation of its own account yet, nor the contact's announcement, which went to device 1), while the contact may already
        // require the proof for it. It therefore always sends the record; an older app ignores the unknown tail record.
        if self.local_device == DEVICE_ID {
            if !self.pq_peer(peer_identity).is_some_and(|p| p.cap3) {
                return None;
            }
            let mine = (self.local_device, pq_list::dev_hash(&pk));
            if !self.pq_list_entry(&own)?.devices.contains(&mine) {
                return None;
            }
        }
        let fp = self.own_pq_fingerprint()?;
        let record = self.inner.session_store.load_session(peer_addr).now_or_never()?.ok()??;
        let pending = pending_initiation(&record.serialize().ok()?)?;
        let facts = crate::pair::InitiationFacts {
            sender_id: &own,
            sender_device: self.local_device,
            recipient_id: peer_identity,
            recipient_device: peer_device,
            pre_key_id: pending.pre_key_id,
            signed_pre_key_id: pending.signed_pre_key_id,
            kyber_pre_key_id: pending.kyber_pre_key_id,
            kyber_ciphertext: &pending.kyber_ciphertext,
            base_key: &pending.base_key,
        };
        let sig = self.pq_dev_sign(&crate::pq::init_input(&fp, &facts), pq_list::CTX_DEV_INIT)?;
        Some((pq_list::TAIL_PQ_DEV_INIT, pq_list::key_and_sig_body(&pk, &sig)))
    }

    // ───── the attestation attached to a PreKey message (record 12) ────────────────────────────────────────────

    /// Device 1: attach our newest attestation to a PreKey message to a contact that announced support, unless this process
    /// already handed it to the host for that contact (the inner message 0x18 is on its way). The receiver adopts it before it
    /// checks the `Q_dev` proof (`adopt_attached_pq_object`), so a restored or transferred primary, whose device key and `Q_dev`
    /// are new, is accepted by contacts that pinned the old ones.
    pub(super) fn pq_list_object_record_for_send(&mut self, peer_addr: &ProtocolAddress, peer_identity: &[u8]) -> Option<(u8, Vec<u8>)> {
        let own = self.identity_public_bytes();
        if !self.pq_lists_enabled() || self.local_device != DEVICE_ID || peer_identity == own.as_slice() || !self.pq_peer(peer_identity).is_some_and(|p| p.cap3) {
            return None;
        }
        let counter = self.peer_list(&own)?.counter;
        if self.pq_obj_sent.iter().any(|(i, c)| i.as_slice() == peer_identity && *c == counter) {
            return None;
        }
        let record = self.inner.session_store.load_session(peer_addr).now_or_never()?.ok()??;
        pending_initiation(&record.serialize().ok()?)?;
        let object = self.own_pq_attestation()?;
        (object.len() <= pq_list::MAX_LIST_OBJECT_LEN).then_some((pq_list::TAIL_PQ_LIST_OBJECT, object))
    }

    /// What adopting an attached attestation can change, taken before a message is judged.
    pub(super) fn list_state(&self) -> ListState {
        ListState {
            pq_lists: self.pq_lists.clone(),
            pq_staged: self.pq_staged.clone(),
            pq_pending: self.pq_pending.clone(),
            peer_lists: self.peer_lists.clone(),
            device_gate: self.device_gate.clone(),
        }
    }

    /// Put back what was there before a message that ended up refused.
    pub(super) fn restore_list_state(&mut self, before: ListState) {
        self.pq_lists = before.pq_lists;
        self.pq_staged = before.pq_staged;
        self.pq_pending = before.pq_pending;
        self.peer_lists = before.peer_lists;
        self.device_gate = before.device_gate;
    }

    /// An attestation attached to a decrypted PreKey message: verify it, hold it, and adopt the classical list inside, so that the
    /// device proof of the same message is checked against the newest attestation. Errors change nothing.
    pub(super) fn adopt_attached_pq_object(&mut self, identity: &[u8], d: &Decrypted) {
        let Some(object) = d.tail.pq_ext.as_ref().and_then(|e| e.list_object.as_ref()) else { return };
        if !self.pq_lists_enabled() || identity == self.identity_public_bytes().as_slice() {
            return;
        }
        let now = now_millis() / 1000;
        if let Ok(wire) = self.stage_pq_device_list(identity, object, now) {
            let _ = self.apply_device_list(identity, &wire, now);
        }
    }

    // ───── registration of a linked device's Q_dev with device 1 (record 11) ───────────────────────────────────

    pub(super) fn pq_dev_reg_record_for_send(&mut self, peer_identity: &[u8], peer_device: u8, key: &[u8]) -> Option<(u8, Vec<u8>)> {
        let own = self.identity_public_bytes();
        if !self.pq_lists_enabled() || self.local_device == DEVICE_ID || peer_identity != own.as_slice() || peer_device != DEVICE_ID {
            return None;
        }
        let pk = self.own_pq_device_public()?;
        let mine = (self.local_device, pq_list::dev_hash(&pk));
        if self.pq_list_entry(&own).is_some_and(|e| e.devices.contains(&mine)) {
            return None;
        }
        if self.pq_reg_attach.iter().find(|(k, _)| k.as_slice() == key).map_or(0, |(_, n)| *n) >= PQ_REG_TIMES {
            return None;
        }
        let sig = self.pq_dev_sign(&pq_list::dev_reg_input(&own, self.local_device, &pk), pq_list::CTX_DEV_REG)?;
        Some((pq_list::TAIL_PQ_DEV_REG, pq_list::key_and_sig_body(&pk, &sig)))
    }

    pub(super) fn note_pq_reg_sent(&mut self, key: &[u8]) {
        match self.pq_reg_attach.iter().position(|(k, _)| k.as_slice() == key) {
            Some(i) => self.pq_reg_attach[i].1 = self.pq_reg_attach[i].1.saturating_add(1),
            None => self.pq_reg_attach.push((key.to_vec(), 1)),
        }
    }

    /// Device 1: a listed linked device registered its `Q_dev`. The registration is self-signed by that key (proof of possession)
    /// and arrives through the device gate, so it comes from the device whose id it names.
    pub(super) fn register_pq_device(&mut self, device: u8, public_key: &[u8], signature: &[u8]) {
        if device == DEVICE_ID || device > MAX_DEVICES || self.local_device != DEVICE_ID || !self.pq_lists_enabled() {
            return;
        }
        let own = self.identity_public_bytes();
        if !self.peer_devices(&own).contains(&device) {
            return;
        }
        if !crate::pq::verify(public_key, &pq_list::dev_reg_input(&own, device, public_key), pq_list::CTX_DEV_REG, signature) {
            return;
        }
        match self.pq_dev_regs.iter().position(|(i, _)| *i == device) {
            Some(i) => {
                if self.pq_dev_regs[i].1 != public_key {
                    self.pq_dev_regs[i].1 = public_key.to_vec();
                }
            }
            None => self.pq_dev_regs.push((device, public_key.to_vec())),
        }
    }

    // ───── capability record 9 ─────────────────────────────────────────────────────────────────────────────────

    pub(super) fn pq3_marker_for(&self, peer_identity: &[u8], key: &[u8]) -> Option<Vec<u8>> {
        let own = self.identity_public_bytes();
        if !self.pq_lists_enabled() || peer_identity == own.as_slice() {
            return None;
        }
        // Independent of whether the peer announced itself: it learns about us from what we send, not from what it sends.
        let sent = self.pq3_marker_attach.iter().find(|(k, _)| k.as_slice() == key).map_or(0, |(_, n)| *n);
        (sent < PQ3_MARKER_TIMES).then(|| vec![pq_list::RECORD_VERSION])
    }

    pub(super) fn note_pq3_marker_sent(&mut self, key: &[u8]) {
        match self.pq3_marker_attach.iter().position(|(k, _)| k.as_slice() == key) {
            Some(i) => self.pq3_marker_attach[i].1 = self.pq3_marker_attach[i].1.saturating_add(1),
            None => {
                if self.pq3_marker_attach.len() >= MAX_PAIR_ENTRIES {
                    self.pq3_marker_attach.remove(0);
                }
                self.pq3_marker_attach.push((key.to_vec(), 1));
            }
        }
    }

    // ───── for the tests of other crates: what an attacker holds ───────────────────────────────────────────────

    /// Tests only: give this store the classical list key of `other` (an attacker who broke Curve25519 recovers it).
    #[doc(hidden)]
    pub fn test_copy_classical_list_key_from(&mut self, other: &DeviceStore) {
        self.list_key = other.list_key.clone();
    }

    /// Tests only: the PQ block of a version 3 group object as a device that holds `Q_id` and its own `Q_dev` (a removed or stolen
    /// linked device) would sign it, whatever this store's role.
    #[doc(hidden)]
    pub fn test_forge_group_block(&self, kind: u8, prefix: &[u8]) -> Option<Vec<u8>> {
        let seed = self.pq_seed?;
        let fp = self.own_pq_fingerprint()?;
        let pk = self.own_pq_device_public()?;
        let qid_sig = crate::pq::sign(&seed, &pq_list::group_input(kind, &fp, prefix), pq_list::CTX_GROUP)?;
        let dev_sig = self.pq_dev_sign(&pq_list::group_dev_input(kind, &fp, prefix, &pk), pq_list::CTX_GROUP_DEV)?;
        Some(GroupBlock { qid_sig, dev_pk: pk, dev_sig }.encode())
    }

    // ───── group operations and bootstraps (version 3) ─────────────────────────────────────────────────────────

    /// Can this device sign version 3 group objects? Device 1, with `Q_id`, a `Q_dev`, and our own attestation naming that `Q_dev`.
    pub fn pq_group_ready(&self) -> bool {
        if !self.pq_lists_enabled() || self.local_device != DEVICE_ID || self.pq_own().is_none() {
            return false;
        }
        let own = self.identity_public_bytes();
        let h = self.own_dev_hash();
        h != [0u8; 32] && self.pq_dev_hash_for(&own, DEVICE_ID) == Some(h)
    }

    /// Can we verify the version 3 group objects of `identity`: we hold its certificate and an attestation naming a `Q_dev` for
    /// device 1, and it announced support (it can verify ours)?
    pub fn pq_group_capable(&self, identity: &[u8]) -> bool {
        let (identity, _) = split_peer(identity);
        if !self.pq_lists_enabled() {
            return false;
        }
        if identity == self.identity_public_bytes().as_slice() {
            return self.pq_group_ready();
        }
        self.pq_id_for(identity).is_some() && self.pq_dev_hash_for(identity, DEVICE_ID).is_some() && self.pq_peer(identity).is_some_and(|p| p.cap3)
    }

    /// The PQ block of a version 3 group object: `Q_id` and the `Q_dev` of device 1 over `kind || F || prefix`, `prefix` being
    /// the classical encoding of the object up to and including its XEd25519 signature.
    pub fn pq_sign_group(&self, kind: u8, prefix: &[u8]) -> Option<Vec<u8>> {
        if !self.pq_group_ready() {
            return None;
        }
        let seed = self.pq_seed?;
        let fp = self.own_pq_fingerprint()?;
        let pk = self.own_pq_device_public()?;
        let qid_sig = crate::pq::sign(&seed, &pq_list::group_input(kind, &fp, prefix), pq_list::CTX_GROUP)?;
        let dev_sig = self.pq_dev_sign(&pq_list::group_dev_input(kind, &fp, prefix, &pk), pq_list::CTX_GROUP_DEV)?;
        Some(GroupBlock { qid_sig, dev_pk: pk, dev_sig }.encode())
    }

    /// Check the PQ block of a group object signed by `operator`. Both signatures must verify, and the device key must be the one
    /// the operator's attestation names for device 1: a removed device holds `Q_id` and the identity key, not that key.
    pub fn pq_verify_group(&self, operator: &[u8], kind: u8, prefix: &[u8], block: &[u8]) -> PqGroupVerdict {
        if !self.pq_lists_enabled() {
            return PqGroupVerdict::NeedMaterial;
        }
        let Some(gb) = GroupBlock::decode(block) else { return PqGroupVerdict::Invalid };
        let Some((qid_pk, fp)) = self.pq_id_for(operator) else { return PqGroupVerdict::NeedMaterial };
        let Some(entry) = self.pq_list_entry(operator) else { return PqGroupVerdict::NeedMaterial };
        let Some((_, h)) = entry.devices.iter().find(|(i, _)| *i == DEVICE_ID) else { return PqGroupVerdict::Invalid };
        if *h == [0u8; 32] || pq_list::dev_hash(&gb.dev_pk) != *h {
            return PqGroupVerdict::Invalid;
        }
        let ok = crate::pq::verify(&qid_pk, &pq_list::group_input(kind, &fp, prefix), pq_list::CTX_GROUP, &gb.qid_sig)
            && crate::pq::verify(&gb.dev_pk, &pq_list::group_dev_input(kind, &fp, prefix, &gb.dev_pk), pq_list::CTX_GROUP_DEV, &gb.dev_sig);
        if ok { PqGroupVerdict::Valid } else { PqGroupVerdict::Invalid }
    }
}

#[cfg(test)]
#[path = "pq_lists_tests.rs"]
mod tests;
