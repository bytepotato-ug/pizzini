//! Attachments on the messenger: chunking, one sealed message per chunk, reassembly, the group variants. The protocol
//! (codec, limits, sanitizer, reassembler) is [`crate::attachment`]; this is the orchestration half of
//! `ChatStore.sendFile` / `shipPreparedAttachment` (ChatStore.swift:2609-2820), `handleFileChunkPayload` (:5184) and
//! `sendGroupAttachment` / `shipPreparedGroupAttachment` / `handleGroupFileChunk` (ChatStoreGroups.swift:860-1344).
//!
//! What stays with the host (platform code): reading the file, metadata stripping (`MetadataStripper`, ImageIO and
//! friends), the sandbox directory and its file protection, thumbnails. The host hands in the bytes it wants sent and
//! stores the bytes of a finished transfer from [`MessengerEvent::AttachmentComplete`].

use super::*;
use crate::actions::{Attachment as RowAttachment, RowKind, Scope, Side};
use crate::attachment::{self, FeedResult, FileChunkEnvelope};
use crate::envelope::join_group_body;
use crate::group::GroupId;

/// What a file send leaves behind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentFile {
    pub attachment_id: [u8; 16],
    pub row_id: String,
    pub sanitized_filename: String,
    pub chunks: usize,
}

impl Messenger {
    /// Send a file to a contact (`scope` 33 bytes) or a group (16 bytes). `bytes` are what goes on the wire: the host has
    /// stripped the metadata already. The name is sanitized here; types that run when tapped on iOS are refused.
    pub async fn send_file(&self, scope: &[u8], filename: &str, mime: Option<&str>, bytes: &[u8], caption: Option<&str>) -> Result<SentFile, MessengerError> {
        let safe = attachment::sanitize_filename(filename);
        if attachment::is_blocked_at_send(&safe) {
            self.append_system(scope, format!("Can't send {safe}: files of this type can run when tapped on iOS. Pizzini blocks them at send."));
            return Err(MessengerError::Attachment("blocked type".into()));
        }
        let mime = mime.unwrap_or("application/octet-stream");
        let aid: [u8; 16] = rand_bytes();
        let chunks = attachment::split(aid, mime, &safe, bytes).map_err(|_| MessengerError::Attachment("too large".into()))?;
        let caption = caption.map(|c| crate::card::swift_trim(c).to_string()).unwrap_or_default();
        if scope.len() == 16 {
            let id = <GroupId>::try_from(scope).map_err(|_| MessengerError::UnknownGroup)?;
            self.ship_group_attachment(&id, aid, &safe, mime, &chunks, bytes.len() as u64, caption).await
        } else {
            self.ship_attachment(scope, aid, &safe, mime, &chunks, bytes.len() as u64, caption).await
        }
    }

    /// `shipPreparedAttachment` (ChatStore.swift:2750): all tokens up front, then chunk by chunk.
    #[allow(clippy::too_many_arguments)]
    async fn ship_attachment(&self, peer: &[u8], aid: [u8; 16], name: &str, mime: &str, chunks: &[FileChunkEnvelope], total: u64, caption: String) -> Result<SentFile, MessengerError> {
        self.gate_one_to_one(peer).await?;
        let remaining = self.contact(peer).and_then(|c| c.outbound_chain).map_or(0, |c| u64::from(c.length) - u64::from(c.next_index - 1));
        if remaining < chunks.len() as u64 {
            let msg = if remaining == 0 {
                "Refreshing connection, re-attach this file once it's back online.".to_string()
            } else {
                format!("Chain almost spent, {remaining} tokens left, need {}. Refreshing.", chunks.len())
            };
            self.append_system(peer, msg);
            self.request_bundle(peer).await;
            return Err(MessengerError::NoChain);
        }
        for (i, env) in chunks.iter().enumerate() {
            let mut inner = vec![InnerKind::FileChunk.byte()];
            inner.extend(env.encode().map_err(|e| MessengerError::Attachment(e.to_string()))?);
            let Some(tok) = self.mint(peer) else {
                self.append_system(peer, format!("Chain exhausted mid-attachment after {i}/{} chunks. Re-send to refresh.", chunks.len()));
                self.request_bundle(peer).await;
                return Err(MessengerError::NoChain);
            };
            let extra = Extra { attachment: Some((aid.to_vec(), i as u32, chunks.len() as u32)), ..Extra::default() };
            self.send_with_token(peer, rand_bytes(), &inner, extra, tok).await?;
        }
        let row = self.sent_attachment_row(aid, caption, (name, mime, total), None);
        let row_id = row.id.clone();
        self.st().logs.entry(peer.to_vec()).or_default().rows.push(row);
        self.changed();
        self.maybe_request_proactive_rotation(peer).await;
        Ok(SentFile { attachment_id: aid, row_id, sanitized_filename: name.to_string(), chunks: chunks.len() })
    }

    fn sent_attachment_row(&self, aid: [u8; 16], caption: String, (name, mime, total): (&str, &str, u64), gmid: Option<Vec<u8>>) -> Row {
        Row {
            id: self.new_row_id(),
            side: Side::Me,
            kind: RowKind::Attachment,
            text: caption,
            timestamp: self.now(),
            attachment: Some(RowAttachment {
                attachment_id: aid.to_vec(),
                sandbox_path: None,
                filename: name.to_string(),
                byte_size: total,
                mime: mime.to_string(),
                tier: crate::attachment::tier_for_filename(name).as_str().to_string(),
                is_inbound: false,
            }),
            group_message_id: gmid,
            ..Row::default()
        }
    }

    /// `shipPreparedGroupAttachment` (ChatStoreGroups.swift:997): every chunk is encrypted once with the sender key and
    /// goes to every member as its own sealed message; each chunk's chain advance is saved before the next.
    #[allow(clippy::too_many_arguments)]
    async fn ship_group_attachment(&self, id: &GroupId, aid: [u8; 16], name: &str, mime: &str, chunks: &[FileChunkEnvelope], total: u64, caption: String) -> Result<SentFile, MessengerError> {
        let dist = self.group_send_gates(id).await?;
        let gmid: [u8; 16] = rand_bytes();
        let mut skipped_total = 0usize;
        for (i, env) in chunks.iter().enumerate() {
            let plaintext = env.encode().map_err(|e| MessengerError::Attachment(e.to_string()))?;
            let ct = self
                .0
                .store
                .lock()
                .map_err(|_| MessengerError::Lock)?
                .group_encrypt(dist, &plaintext)
                .map_err(|e| {
                    self.append_system(id, format!("Couldn't encrypt chunk {i}/{} of this attachment. Try sending it again.", chunks.len()));
                    MessengerError::Crypto(e.to_string())
                })?;
            // A force quit between the encrypt and the save would roll the chain back one step (:1061).
            if !self.persist() {
                return Err(MessengerError::PersistFailed);
            }
            let mut inner = vec![InnerKind::GroupFileChunk.byte()];
            inner.extend(join_group_body(id, &ct));
            let extra = Extra { attachment: Some((aid.to_vec(), i as u32, chunks.len() as u32)), group_message_id: Some(gmid.to_vec()) };
            let (legs, skipped) = self.prepare_group_legs(id, &inner, &extra);
            skipped_total += skipped.len();
            let ids: Vec<MessageId> = legs.iter().map(|l| l.id).collect();
            self.persist_or_fail(&ids)?;
            // Our other devices get the chunk in the clear (inside their own sealed channel); nothing is kept for a device
            // that cannot be reached, a catch up of up to 1024 chunks would not fit the backlog (:1071).
            let mut transcript = vec![InnerKind::FileChunk.byte()];
            transcript.extend_from_slice(&plaintext);
            self.send_transcripts(id, rand_bytes(), self.now(), &transcript, false).await;
            self.ship_legs_jittered(legs, inner, true);
        }
        if skipped_total > 0 {
            self.diag(format!("group attachment: {skipped_total} chunk legs skipped (no chain or no contact)"));
        }
        let row = self.sent_attachment_row(aid, caption, (name, mime, total), Some(gmid.to_vec()));
        let row_id = row.id.clone();
        self.st().logs.entry(id.to_vec()).or_default().rows.push(row);
        if let Some(g) = self.st().groups.iter_mut().find(|g| &g.id == id) {
            g.sent_since_rotation = g.sent_since_rotation.wrapping_add(chunks.len() as u32);
        }
        self.changed();
        Ok(SentFile { attachment_id: aid, row_id, sanitized_filename: name.to_string(), chunks: chunks.len() })
    }

    // ───── receiving ───────────────────────────────────────────────────

    /// `handleFileChunkPayload` (ChatStore.swift:5184): every chunk is acknowledged, malformed ones too.
    pub(super) async fn receive_file_chunk(&self, peer: Vec<u8>, mid: MessageId, bytes: Vec<u8>, inner: Inner, size: usize) {
        let now = self.now();
        let env = match FileChunkEnvelope::decode(&bytes) {
            Ok(e) => e,
            Err(_) => {
                self.append_system(&peer, "Got a malformed file chunk. Dropped.".into());
                self.emit_ack(&peer, &mid).await;
                return;
            }
        };
        let outcome = self.st().reassembler.feed(&env, &peer, now);
        match outcome {
            FeedResult::Progress { .. } => {}
            FeedResult::Rejected(r) => self.diag(format!("reassembler rejected chunk: {}", r.name())),
            FeedResult::Complete(done) => {
                let scope = Scope::one_to_one(peer.clone(), f64::from(self.contact(&peer).map_or(DEFAULT_TTL_SECONDS, |c| c.ttl_seconds)));
                let row = Row {
                    id: self.new_row_id(),
                    side: Side::Peer,
                    kind: RowKind::Attachment,
                    timestamp: now,
                    attachment: Some(RowAttachment {
                        attachment_id: done.attachment_id.to_vec(),
                        sandbox_path: None,
                        filename: done.sanitized_filename.clone(),
                        byte_size: done.total_size,
                        mime: done.mime.clone(),
                        tier: done.tier.as_str().to_string(),
                        is_inbound: true,
                    }),
                    ..Row::default()
                };
                let row_id = self.add_received_row(&scope, row);
                if row_id.is_some() {
                    if let Some(c) = self.st().contacts.get_mut(&peer) {
                        c.session_established = true;
                    }
                }
                // The finished bytes live only in this event, so it waits for room instead of being dropped; the chunk is
                // acknowledged after it was accepted (`deliver` below), and the order AttachmentComplete before Received stays.
                self.emit(MessengerEvent::AttachmentComplete { scope: peer.clone(), from: peer.clone(), row_id, completion: Box::new(done) }).await;
            }
        }
        self.deliver(peer, mid, inner, size, true).await;
    }

    /// `handleGroupFileChunk` (ChatStoreGroups.swift:1214).
    pub(super) async fn handle_group_file_chunk(&self, sender: &[u8], payload: &[u8]) {
        let Some((gid, _ct, pt)) = self.receive_group_ciphertext(sender, payload, "groupFileChunk") else { return };
        let Ok(env) = FileChunkEnvelope::decode(&pt) else {
            self.diag("groupFileChunk: malformed FileChunkEnvelope, dropped");
            return;
        };
        let now = self.now();
        let key = (sender.to_vec(), env.attachment_id);
        // First chunk records the group, later ones must agree: a sender who flips the group mid transfer is hostile (:1289).
        let flip = {
            let mut st = self.st();
            match st.group_routing.get(&key) {
                Some(prior) if *prior != gid => {
                    st.group_routing.remove(&key);
                    st.group_reassembler.discard(sender, &env.attachment_id);
                    true
                }
                _ => false,
            }
        };
        if flip {
            self.diag("groupFileChunk: group flip mid attachment, partial discarded");
            return;
        }
        let outcome = self.st().group_reassembler.feed(&env, sender, now);
        // The routing entry exists only while the reassembler holds an open transfer for the key, so the map is bounded by the
        // reassembler's own limits and a rejected or repeated chunk leaves nothing behind.
        match outcome {
            FeedResult::Progress { .. } => {
                self.st().group_routing.insert(key, gid);
            }
            FeedResult::Rejected(r) => {
                // A rejection closes the transfer only when this chunk opened it; a repeated chunk of an open transfer keeps
                // its entry, or a later chunk from another group would no longer be seen as a switch.
                {
                    let mut st = self.st();
                    if !st.group_reassembler.is_open(sender, &env.attachment_id) {
                        st.group_routing.remove(&key);
                    }
                }
                self.diag(format!("group reassembler rejected chunk: {}", r.name()));
            }
            FeedResult::Complete(done) => {
                self.st().group_routing.remove(&key);
                let scope = Scope::group(gid.to_vec());
                let row = Row {
                    id: self.new_row_id(),
                    side: Side::Peer,
                    kind: RowKind::Attachment,
                    timestamp: now,
                    attachment: Some(RowAttachment {
                        attachment_id: done.attachment_id.to_vec(),
                        sandbox_path: None,
                        filename: done.sanitized_filename.clone(),
                        byte_size: done.total_size,
                        mime: done.mime.clone(),
                        tier: done.tier.as_str().to_string(),
                        is_inbound: true,
                    }),
                    sender_peer_id: Some(sender.to_vec()),
                    ..Row::default()
                };
                let row_id = self.add_received_row(&scope, row);
                self.emit(MessengerEvent::AttachmentComplete { scope: gid.to_vec(), from: sender.to_vec(), row_id, completion: Box::new(done) }).await;
            }
        }
    }

    /// The 24 hour cleanup of open transfers (`runRetryWalk`, ChatStore.swift:5459-5475).
    pub(crate) fn discard_stale_transfers(&self, now: f64) {
        let mut st = self.st();
        for s in st.reassembler.stale_entries(now) {
            st.reassembler.discard(&s.peer, &s.attachment_id);
        }
        for s in st.group_reassembler.stale_entries(now) {
            st.group_reassembler.discard(&s.peer, &s.attachment_id);
            st.group_routing.remove(&(s.peer.clone(), s.attachment_id));
        }
    }
}
