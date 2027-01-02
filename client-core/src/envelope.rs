//! The inner envelope: `u8 kind || body` (PROTOCOL 11), every kind the iOS app sends or accepts.
//!
//! Sources, all Swift, all replayed by `tests/client_vectors.rs`:
//! * kinds and layouts: `InnerEnvelopeKind` in `swift/Sources/PizziniCryptoCore/RelayClient.swift:150-250`;
//! * reply, edit, delete, reaction and the group tagged form: `pizzini/pizzini/MessageActions.swift`;
//! * group bodies `[16] group_id || rest`: `pizzini/pizzini/GroupEnvelope.swift`;
//! * chain seed bodies: `pizzini/pizzini/HashChainToken.swift`;
//! * sentTranscript and readSync: `pizzini/pizzini/Devices/DeviceMessages.swift`;
//! * accountSync: `pizzini/pizzini/Devices/AccountSync.swift`.
//!
//! What stays opaque here, on purpose, because its rules belong to stage 2 (docs/ANDROID.md 3.2):
//! the `FileChunkEnvelope` of kind 0x05, the group operation of 0x08, the sender key messages inside the
//! group kinds (0x06, 0x07, 0x09, 0x0A, 0x11), and the signed device list of 0x13 (its codec is the shared
//! `pizzini-device-list` crate). Their length rules (the 16 byte group id) are enforced.

use unicode_segmentation::UnicodeSegmentation;

use crate::emoji_table::EMOJI_RANGES;
use crate::token::{self, Chain};

pub const ID_LEN: usize = 16;

/// Swift `String(data:encoding: .utf8)`: strict UTF-8, and a leading U+FEFF is dropped (Foundation reads it as a byte order
/// mark; found by the golden vectors `inner_chat_bom`, `inner_reply_bom`, `inner_reaction_bom_emoji`,
/// `inner_account_sync_contact_added_bom_name`). Every place the Swift code decodes text this way uses this here.
pub fn foundation_utf8(bytes: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(bytes).ok()?;
    Some(s.strip_prefix('\u{FEFF}').unwrap_or(s).to_string())
}

/// Inner kinds. `0x03` was `tokenRefillRequest` in v1 and is not a kind any more (RelayClient.swift:153-156).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum InnerKind {
    Chat = 0x01,
    Ack = 0x02,
    ReadReceipt = 0x04,
    FileChunk = 0x05,
    GroupChat = 0x06,
    GroupKeyDistribution = 0x07,
    GroupOp = 0x08,
    GroupBootstrap = 0x09,
    GroupFileChunk = 0x0A,
    ChainSeedDelivery = 0x0B,
    ChainRefreshRequest = 0x0C,
    Reply = 0x0D,
    Edit = 0x0E,
    DeleteForEveryone = 0x0F,
    Reaction = 0x10,
    GroupAction = 0x11,
    SessionRefresh = 0x12,
    DeviceList = 0x13,
    SentTranscript = 0x14,
    ReadSync = 0x15,
    AccountSync = 0x16,
    PqIdentity = 0x17,
    PqDeviceList = 0x18,
}

impl InnerKind {
    pub fn from_byte(b: u8) -> Option<Self> {
        use InnerKind::*;
        Some(match b {
            0x01 => Chat,
            0x02 => Ack,
            0x04 => ReadReceipt,
            0x05 => FileChunk,
            0x06 => GroupChat,
            0x07 => GroupKeyDistribution,
            0x08 => GroupOp,
            0x09 => GroupBootstrap,
            0x0A => GroupFileChunk,
            0x0B => ChainSeedDelivery,
            0x0C => ChainRefreshRequest,
            0x0D => Reply,
            0x0E => Edit,
            0x0F => DeleteForEveryone,
            0x10 => Reaction,
            0x11 => GroupAction,
            0x12 => SessionRefresh,
            0x13 => DeviceList,
            0x14 => SentTranscript,
            0x15 => ReadSync,
            0x16 => AccountSync,
            0x17 => PqIdentity,
            0x18 => PqDeviceList,
            _ => return None,
        })
    }
    pub fn byte(self) -> u8 {
        self as u8
    }
}

// ───── Message actions (MessageActions.swift) ──────────────────────────

/// MessageActions.swift:29-47.
pub mod limits {
    /// Edit and delete accepted while the target is at most 48 hours old (:32).
    pub const EDIT_DELETE_WINDOW_SECS: u64 = 48 * 60 * 60;
    /// Text of a reply or edit, UTF-8 bytes (:38).
    pub const MAX_TEXT_BYTES: usize = 32 * 1024;
    /// One grapheme cluster, at most 32 UTF-8 bytes (:41).
    pub const MAX_EMOJI_BYTES: usize = 32;
    pub const MAX_REACTIONS_PER_MESSAGE: usize = 256;
    pub const TARGET_LEN: usize = 16;
    pub const STAMP_LEN: usize = 8;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MessageAction {
    Reply { target: [u8; ID_LEN], text: String },
    Edit { target: [u8; ID_LEN], text: String },
    DeleteForEveryone { target: [u8; ID_LEN] },
    /// `emoji == None` removes the sender's reaction.
    Reaction { target: [u8; ID_LEN], emoji: Option<String> },
}

impl MessageAction {
    pub fn target(&self) -> &[u8; ID_LEN] {
        match self {
            Self::Reply { target, .. } | Self::Edit { target, .. } | Self::DeleteForEveryone { target } | Self::Reaction { target, .. } => target,
        }
    }
    pub fn kind(&self) -> InnerKind {
        match self {
            Self::Reply { .. } => InnerKind::Reply,
            Self::Edit { .. } => InnerKind::Edit,
            Self::DeleteForEveryone { .. } => InnerKind::DeleteForEveryone,
            Self::Reaction { .. } => InnerKind::Reaction,
        }
    }
}

/// MessageActions.swift:57-69 (`badTargetLength` cannot happen here: a target is a `[u8; 16]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionError {
    TooShort,
    InvalidUtf8,
    EmptyText,
    TextTooLong,
    InvalidEmoji,
    LengthMismatch,
    TrailingBytes,
    UnsupportedVersion(u8),
    UnknownAction(u8),
    WrongKind,
}

/// Group plaintext tag version (MessageActions.swift:215).
pub const GROUP_TAG_VERSION: u8 = 0x01;

/// Milliseconds since 1970 of `unix_secs`, the unit of `sent_at_ms` (`messageActionStamp`, :48-51).
pub fn action_stamp(unix_millis: i64) -> u64 {
    unix_millis.max(0) as u64
}

/// The receiver side time of an action: the sender's stamp, never later than the local clock (`messageActionTime`, :54-56).
pub fn action_time_millis(stamp: u64, now_millis: u64) -> u64 {
    stamp.min(now_millis)
}

/// The `Emoji` scalar ranges used by `is_valid_reaction_emoji`, generated from Swift's own property (`scripts/gen-emoji-table.swift`).
pub fn emoji_ranges() -> &'static [(u32, u32)] {
    EMOJI_RANGES
}

fn is_emoji_scalar(v: u32) -> bool {
    EMOJI_RANGES.binary_search_by(|&(lo, hi)| if v < lo { std::cmp::Ordering::Greater } else if v > hi { std::cmp::Ordering::Less } else { std::cmp::Ordering::Equal }).is_ok()
}

/// Exactly one grapheme cluster, at most 32 UTF-8 bytes, emoji scalars only (plus joiners, variation selectors,
/// skin tones, tags, keycap), ASCII only as a keycap base (MessageActions.swift:277-295).
pub fn is_valid_reaction_emoji(s: &str) -> bool {
    if s.graphemes(true).count() != 1 || s.len() > limits::MAX_EMOJI_BYTES {
        return false;
    }
    let has_keycap = s.contains('\u{20E3}');
    let mut saw_emoji = false;
    for c in s.chars() {
        match c as u32 {
            0x200D | 0xFE0F | 0x20E3 => {}
            0xE0020..=0xE007F => {}
            0x1F3FB..=0x1F3FF | 0x1F1E6..=0x1F1FF => saw_emoji = true,
            v => {
                if !is_emoji_scalar(v) {
                    return false;
                }
                if v < 0x80 && !has_keycap {
                    return false;
                }
                saw_emoji = true;
            }
        }
    }
    saw_emoji
}

/// Swift `trimmingCharacters(in: .whitespacesAndNewlines)`.isEmpty (MessageActions.swift:196).
fn blank(s: &str) -> bool {
    crate::card::swift_trim(s).is_empty()
}

/// Body only, `target || u64 sent_at_ms || ...` (MessageActions.swift `encodeBody`, :100-128).
pub fn encode_action_body(action: &MessageAction, sent_at_ms: u64) -> Result<Vec<u8>, ActionError> {
    let mut out = Vec::new();
    out.extend_from_slice(action.target());
    out.extend_from_slice(&sent_at_ms.to_be_bytes());
    match action {
        MessageAction::Reply { text, .. } | MessageAction::Edit { text, .. } => {
            if text.is_empty() {
                return Err(ActionError::EmptyText);
            }
            if text.len() > limits::MAX_TEXT_BYTES {
                return Err(ActionError::TextTooLong);
            }
            out.extend_from_slice(text.as_bytes());
        }
        MessageAction::DeleteForEveryone { .. } => {}
        MessageAction::Reaction { emoji, .. } => match emoji {
            Some(e) => {
                if !is_valid_reaction_emoji(e) {
                    return Err(ActionError::InvalidEmoji);
                }
                out.push(e.len() as u8);
                out.extend_from_slice(e.as_bytes());
            }
            None => out.push(0),
        },
    }
    Ok(out)
}

/// `kind || body` (MessageActions.swift `encodeInner`, :131-135).
pub fn encode_action_inner(action: &MessageAction, sent_at_ms: u64) -> Result<Vec<u8>, ActionError> {
    let mut out = vec![action.kind().byte()];
    out.extend(encode_action_body(action, sent_at_ms)?);
    Ok(out)
}

fn decode_text(bytes: &[u8]) -> Result<String, ActionError> {
    if bytes.is_empty() {
        return Err(ActionError::EmptyText);
    }
    if bytes.len() > limits::MAX_TEXT_BYTES {
        return Err(ActionError::TextTooLong);
    }
    let text = crate::text_clean::clean_text(&foundation_utf8(bytes).ok_or(ActionError::InvalidUtf8)?);
    if blank(&text) {
        return Err(ActionError::EmptyText);
    }
    Ok(text)
}

/// Decode the body after inner kind `kind_byte`, with the sender's `sent_at_ms` (`decodeStamped`, :146-155).
pub fn decode_action_stamped(kind_byte: u8, body: &[u8]) -> Result<(MessageAction, u64), ActionError> {
    let head = limits::TARGET_LEN + limits::STAMP_LEN;
    if body.len() < head {
        return Err(ActionError::TooShort);
    }
    let target: [u8; ID_LEN] = body[..ID_LEN].try_into().map_err(|_| ActionError::TooShort)?;
    let stamp = u64::from_be_bytes(body[ID_LEN..head].try_into().map_err(|_| ActionError::TooShort)?);
    let rest = &body[head..];
    let action = match kind_byte {
        0x0D => MessageAction::Reply { target, text: decode_text(rest)? },
        0x0E => MessageAction::Edit { target, text: decode_text(rest)? },
        0x0F => {
            if !rest.is_empty() {
                return Err(ActionError::TrailingBytes);
            }
            MessageAction::DeleteForEveryone { target }
        }
        0x10 => {
            let len = *rest.first().ok_or(ActionError::TooShort)? as usize;
            let emoji_bytes = &rest[1..];
            if emoji_bytes.len() != len {
                return Err(ActionError::LengthMismatch);
            }
            if len == 0 {
                MessageAction::Reaction { target, emoji: None }
            } else {
                if len > limits::MAX_EMOJI_BYTES {
                    return Err(ActionError::InvalidEmoji);
                }
                let emoji = foundation_utf8(emoji_bytes).ok_or(ActionError::InvalidUtf8)?;
                if !is_valid_reaction_emoji(&emoji) {
                    return Err(ActionError::InvalidEmoji);
                }
                MessageAction::Reaction { target, emoji: Some(emoji) }
            }
        }
        _ => return Err(ActionError::WrongKind),
    };
    Ok((action, stamp))
}

fn group_action_byte(a: &MessageAction) -> u8 {
    match a {
        MessageAction::Reply { .. } => 1,
        MessageAction::Edit { .. } => 2,
        MessageAction::DeleteForEveryone { .. } => 3,
        MessageAction::Reaction { .. } => 4,
    }
}

/// `tag_version || action || body`, the plaintext inside the sender key message (:217-232).
pub fn encode_group_plaintext(action: &MessageAction, sent_at_ms: u64) -> Result<Vec<u8>, ActionError> {
    let mut out = vec![GROUP_TAG_VERSION, group_action_byte(action)];
    out.extend(encode_action_body(action, sent_at_ms)?);
    Ok(out)
}

pub fn decode_group_plaintext_stamped(p: &[u8]) -> Result<(MessageAction, u64), ActionError> {
    if p.len() < 2 {
        return Err(ActionError::TooShort);
    }
    if p[0] != GROUP_TAG_VERSION {
        return Err(ActionError::UnsupportedVersion(p[0]));
    }
    let kind = match p[1] {
        1 => 0x0D,
        2 => 0x0E,
        3 => 0x0F,
        4 => 0x10,
        other => return Err(ActionError::UnknownAction(other)),
    };
    decode_action_stamped(kind, &p[2..])
}

/// The inner plaintext a `sentTranscript` carries for a group message or action: `kind || body` of the 1:1 form (PROTOCOL 11.7),
/// made from the plaintext that was sender key encrypted for the group (`MessageActionCodec.transcriptInner(groupKind:groupPlaintext:)`):
/// a `groupChat` plaintext is the text itself (`0x01`), a `groupAction` plaintext is `tag_version || action || body`. Anything
/// else (and a plaintext with another tag version or action) has no transcript.
pub fn group_transcript_inner(group_kind: InnerKind, group_plaintext: &[u8]) -> Option<Vec<u8>> {
    match group_kind {
        InnerKind::GroupChat => {
            let mut out = vec![InnerKind::Chat.byte()];
            out.extend_from_slice(group_plaintext);
            Some(out)
        }
        InnerKind::GroupAction => {
            if group_plaintext.len() < 2 || group_plaintext[0] != GROUP_TAG_VERSION {
                return None;
            }
            let kind = match group_plaintext[1] {
                1 => 0x0D,
                2 => 0x0E,
                3 => 0x0F,
                4 => 0x10,
                _ => return None,
            };
            let mut out = vec![kind];
            out.extend_from_slice(&group_plaintext[2..]);
            Some(out)
        }
        _ => None,
    }
}

/// `SHA-256("pizzini.group-ref.v1" || group_id || sender_identity || SenderKeyMessage)[..16]` (:245-252).
pub fn group_reference_id(group_id: &[u8], sender_identity: &[u8], sender_key_message: &[u8]) -> [u8; ID_LEN] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"pizzini.group-ref.v1");
    h.update(group_id);
    h.update(sender_identity);
    h.update(sender_key_message);
    let d = h.finalize();
    d[..ID_LEN].try_into().expect("16 of 32")
}

// ───── Group bodies (GroupEnvelope.swift) ──────────────────────────────

/// `[16] group_id || rest`; at least 16 bytes, `rest` may be empty (GroupEnvelope.swift:43-47, 59-63, 77-81, 107-111).
pub fn split_group_body(payload: &[u8]) -> Option<([u8; ID_LEN], &[u8])> {
    if payload.len() < ID_LEN {
        return None;
    }
    Some((payload[..ID_LEN].try_into().ok()?, &payload[ID_LEN..]))
}

pub fn join_group_body(group_id: &[u8; ID_LEN], rest: &[u8]) -> Vec<u8> {
    let mut out = group_id.to_vec();
    out.extend_from_slice(rest);
    out
}

// ───── Linked device kinds (DeviceMessages.swift, AccountSync.swift) ───

/// A copy of a message another device of our account sent (DeviceMessages.swift:14-79).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentTranscript {
    pub message_id: [u8; ID_LEN],
    pub sent_at_millis: u64,
    /// 33 bytes (a contact's identity) or 16 bytes (a group id).
    pub recipient: Vec<u8>,
    /// The original inner plaintext, kind byte first.
    pub inner: Vec<u8>,
}

impl SentTranscript {
    pub const IDENTITY_LEN: usize = 33;
    pub const GROUP_ID_LEN: usize = 16;
    /// Chat 0x01, file chunk 0x05, reply 0x0D, edit 0x0E, delete 0x0F, reaction 0x10 (DeviceMessages.swift:28).
    pub const ALLOWED_INNER_KINDS: [u8; 6] = [0x01, 0x05, 0x0D, 0x0E, 0x0F, 0x10];
    /// The biggest padding bucket (:30).
    pub const MAX_INNER_LEN: usize = 262_144;

    pub fn encode(&self) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend_from_slice(&self.message_id);
        d.extend_from_slice(&self.sent_at_millis.to_be_bytes());
        d.extend_from_slice(&(self.recipient.len() as u16).to_be_bytes());
        d.extend_from_slice(&self.recipient);
        d.extend_from_slice(&self.inner);
        d
    }

    /// Strict: lengths exact, recipient 33 or 16 bytes, inner kind allowed, inner at most 262144 bytes (:58-77).
    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < 16 + 8 + 2 + Self::GROUP_ID_LEN + 1 {
            return None;
        }
        let message_id: [u8; ID_LEN] = b[..16].try_into().ok()?;
        let sent_at_millis = u64::from_be_bytes(b[16..24].try_into().ok()?);
        let rl = ((b[24] as usize) << 8) | b[25] as usize;
        if !(rl == Self::IDENTITY_LEN || rl == Self::GROUP_ID_LEN) || b.len() < 26 + rl + 1 {
            return None;
        }
        let recipient = b[26..26 + rl].to_vec();
        let inner = b[26 + rl..].to_vec();
        let kind = *inner.first()?;
        if !Self::ALLOWED_INNER_KINDS.contains(&kind) || inner.len() > Self::MAX_INNER_LEN {
            return None;
        }
        Some(Self { message_id, sent_at_millis, recipient, inner })
    }
}

/// "I read this conversation up to this message" (DeviceMessages.swift:84-118).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadSync {
    pub scope: Vec<u8>,
    pub up_to_message_id: [u8; ID_LEN],
    pub read_at_millis: u64,
}

impl ReadSync {
    pub fn encode(&self) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend_from_slice(&(self.scope.len() as u16).to_be_bytes());
        d.extend_from_slice(&self.scope);
        d.extend_from_slice(&self.up_to_message_id);
        d.extend_from_slice(&self.read_at_millis.to_be_bytes());
        d
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < 2 {
            return None;
        }
        let sl = ((b[0] as usize) << 8) | b[1] as usize;
        if !(sl == SentTranscript::IDENTITY_LEN || sl == SentTranscript::GROUP_ID_LEN) || b.len() != 2 + sl + 16 + 8 {
            return None;
        }
        Some(Self {
            scope: b[2..2 + sl].to_vec(),
            up_to_message_id: b[2 + sl..2 + sl + 16].try_into().ok()?,
            read_at_millis: u64::from_be_bytes(b[2 + sl + 16..].try_into().ok()?),
        })
    }
}

/// Plausibility of a transcript timestamp: at most a day ahead, at most 8 days old (DeviceMessages.swift:134-139).
pub fn transcript_plausible(sent_at_millis: u64, now_millis: i64) -> bool {
    let at = i64::try_from(sent_at_millis).unwrap_or(i64::MAX);
    at <= now_millis.saturating_add(86_400_000) && at >= now_millis.saturating_sub(8 * 86_400_000)
}

/// Only another listed device of OUR account may send transcripts, read syncs and account syncs (DeviceMessages.swift:124-131).
pub fn is_own_sibling(sender: &[u8], sender_device: u8, own_identity: &[u8], own_device: u8, own_devices: &[u8]) -> bool {
    sender == own_identity && sender_device != own_device && own_devices.contains(&sender_device)
}

/// `accountSync` (AccountSync.swift:1-290).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountSync {
    pub stamp_millis: u64,
    pub change: AccountChange,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactState {
    pub identity: Vec<u8>,
    pub verified_at_millis: u64,
    pub muted_at_millis: u64,
    pub ttl_seconds: u32,
    /// 0 follow default, 1 always on, 2 always off.
    pub receipts_mode: u8,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountChange {
    ChatCleared { scope: Vec<u8> },
    MessageRemoved { scope: Vec<u8>, reference: [u8; ID_LEN] },
    BlockChanged { identity: Vec<u8>, blocked: bool },
    ContactAdded { identity: Vec<u8>, source: u8, added_at_millis: u64, name: String, device_list: Vec<u8> },
    ContactChanged(ContactState),
    ContactRemoved { identity: Vec<u8> },
    /// 1 accepted, 2 declined, 3 left.
    GroupDecision { group_id: [u8; ID_LEN], decision: u8 },
    Settings(Vec<(u8, u8)>),
    /// A group operation another device of the account asks device 1 to sign (PROTOCOL 13.9): only device 1 signs group
    /// operations, a request carries the kind and payload of the op (Create, AddMember, RemoveMember, Rename, PromoteAdmin,
    /// DemoteAdmin; for a Create the `group_id` is the one the asking device chose).
    GroupOpRequest { group_id: [u8; ID_LEN], request_id: [u8; ID_LEN], kind: crate::group::GroupOpKind },
}

impl AccountChange {
    pub fn type_byte(&self) -> u8 {
        match self {
            Self::ChatCleared { .. } => 0x01,
            Self::MessageRemoved { .. } => 0x02,
            Self::BlockChanged { .. } => 0x03,
            Self::ContactAdded { .. } => 0x04,
            Self::ContactChanged(_) => 0x05,
            Self::ContactRemoved { .. } => 0x06,
            Self::GroupDecision { .. } => 0x07,
            Self::Settings(_) => 0x08,
            Self::GroupOpRequest { .. } => 0x09,
        }
    }
}

struct Reader<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, i: 0 }
    }
    fn at_end(&self) -> bool {
        self.i == self.b.len()
    }
    fn u8(&mut self) -> Option<u8> {
        let v = *self.b.get(self.i)?;
        self.i += 1;
        Some(v)
    }
    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.i.checked_add(n)?;
        let s = self.b.get(self.i..end)?;
        self.i = end;
        Some(s)
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.bytes(4)?.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.bytes(8)?.try_into().ok()?))
    }
    fn blob16(&mut self, max: usize) -> Option<&'a [u8]> {
        let h = self.bytes(2)?;
        let n = ((h[0] as usize) << 8) | h[1] as usize;
        if n > max {
            return None;
        }
        self.bytes(n)
    }
    fn scope(&mut self) -> Option<Vec<u8>> {
        let s = self.blob16(AccountSync::IDENTITY_LEN)?;
        (s.len() == AccountSync::IDENTITY_LEN || s.len() == AccountSync::GROUP_ID_LEN).then(|| s.to_vec())
    }
}

impl AccountSync {
    pub const VERSION: u8 = 1;
    pub const IDENTITY_LEN: usize = 33;
    pub const GROUP_ID_LEN: usize = 16;
    pub const MAX_NAME_BYTES: usize = 512;
    pub const MAX_LIST_BYTES: usize = 512;
    pub const MAX_SETTINGS: usize = 8;

    pub fn encode(&self) -> Vec<u8> {
        let mut d = vec![Self::VERSION, self.change.type_byte()];
        d.extend_from_slice(&self.stamp_millis.to_be_bytes());
        let blob = |d: &mut Vec<u8>, b: &[u8]| {
            d.extend_from_slice(&(b.len() as u16).to_be_bytes());
            d.extend_from_slice(b);
        };
        match &self.change {
            AccountChange::ChatCleared { scope } => blob(&mut d, scope),
            AccountChange::MessageRemoved { scope, reference } => {
                blob(&mut d, scope);
                d.extend_from_slice(reference);
            }
            AccountChange::BlockChanged { identity, blocked } => {
                d.extend_from_slice(identity);
                d.push(u8::from(*blocked));
            }
            AccountChange::ContactAdded { identity, source, added_at_millis, name, device_list } => {
                d.extend_from_slice(identity);
                d.push(*source);
                d.extend_from_slice(&added_at_millis.to_be_bytes());
                blob(&mut d, name.as_bytes());
                blob(&mut d, device_list);
            }
            AccountChange::ContactChanged(s) => {
                d.extend_from_slice(&s.identity);
                d.extend_from_slice(&s.verified_at_millis.to_be_bytes());
                d.extend_from_slice(&s.muted_at_millis.to_be_bytes());
                d.extend_from_slice(&s.ttl_seconds.to_be_bytes());
                d.push(s.receipts_mode);
                blob(&mut d, s.name.as_bytes());
            }
            AccountChange::ContactRemoved { identity } => d.extend_from_slice(identity),
            AccountChange::GroupDecision { group_id, decision } => {
                d.extend_from_slice(group_id);
                d.push(*decision);
            }
            AccountChange::Settings(pairs) => {
                d.push(pairs.len() as u8);
                for (k, v) in pairs {
                    d.push(*k);
                    d.push(*v);
                }
            }
            AccountChange::GroupOpRequest { group_id, request_id, kind } => {
                d.extend_from_slice(group_id);
                d.extend_from_slice(request_id);
                d.push(kind.kind_byte());
                let payload = kind.encoded_payload().unwrap_or_default();
                d.extend_from_slice(&(payload.len() as u32).to_be_bytes());
                d.extend_from_slice(&payload);
            }
        }
        d
    }

    /// Strict: known version and type, exact lengths, valid UTF-8, bounded strings, enumerations in range,
    /// nothing left over (AccountSync.swift:164-216).
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        if r.u8()? != Self::VERSION {
            return None;
        }
        let ty = r.u8()?;
        let stamp = r.u64()?;
        let change = match ty {
            0x01 => AccountChange::ChatCleared { scope: r.scope()? },
            0x02 => AccountChange::MessageRemoved { scope: r.scope()?, reference: r.bytes(ID_LEN)?.try_into().ok()? },
            0x03 => {
                let identity = r.bytes(Self::IDENTITY_LEN)?.to_vec();
                let flag = r.u8()?;
                if flag > 1 {
                    return None;
                }
                AccountChange::BlockChanged { identity, blocked: flag == 1 }
            }
            0x04 => {
                let identity = r.bytes(Self::IDENTITY_LEN)?.to_vec();
                let source = r.u8()?;
                if source > 2 {
                    return None;
                }
                let added = r.u64()?;
                let name = foundation_utf8(r.blob16(Self::MAX_NAME_BYTES)?)?;
                let list = r.blob16(Self::MAX_LIST_BYTES)?.to_vec();
                AccountChange::ContactAdded { identity, source, added_at_millis: added, name, device_list: list }
            }
            0x05 => {
                let identity = r.bytes(Self::IDENTITY_LEN)?.to_vec();
                let verified = r.u64()?;
                let muted = r.u64()?;
                let ttl = r.u32()?;
                let mode = r.u8()?;
                if mode > 2 {
                    return None;
                }
                let name = foundation_utf8(r.blob16(Self::MAX_NAME_BYTES)?)?;
                AccountChange::ContactChanged(ContactState { identity, verified_at_millis: verified, muted_at_millis: muted, ttl_seconds: ttl, receipts_mode: mode, name })
            }
            0x06 => AccountChange::ContactRemoved { identity: r.bytes(Self::IDENTITY_LEN)?.to_vec() },
            0x07 => {
                let group_id: [u8; ID_LEN] = r.bytes(Self::GROUP_ID_LEN)?.try_into().ok()?;
                let decision = r.u8()?;
                if !(1..=3).contains(&decision) {
                    return None;
                }
                AccountChange::GroupDecision { group_id, decision }
            }
            0x08 => {
                let n = r.u8()? as usize;
                if !(1..=Self::MAX_SETTINGS).contains(&n) {
                    return None;
                }
                let mut pairs = Vec::new();
                let mut seen = Vec::new();
                for _ in 0..n {
                    let k = r.u8()?;
                    let v = r.u8()?;
                    // Only key 1 (default read receipts) exists, value 0 or 1; each key at most once.
                    if k != 1 || seen.contains(&k) || v > 1 {
                        return None;
                    }
                    seen.push(k);
                    pairs.push((k, v));
                }
                AccountChange::Settings(pairs)
            }
            0x09 => {
                let group_id: [u8; ID_LEN] = r.bytes(Self::GROUP_ID_LEN)?.try_into().ok()?;
                let request_id: [u8; ID_LEN] = r.bytes(ID_LEN)?.try_into().ok()?;
                let kind_byte = r.u8()?;
                // RotateSenderKey is no request: a device other than 1 rotates without an operation (13.9).
                if !(0x01..=0x06).contains(&kind_byte) {
                    return None;
                }
                let len = r.u32()? as usize;
                let kind = crate::group::GroupOpKind::decode(kind_byte, r.bytes(len)?)?;
                AccountChange::GroupOpRequest { group_id, request_id, kind }
            }
            _ => return None,
        };
        r.at_end().then_some(Self { stamp_millis: stamp, change })
    }

    /// The object a last writer wins change is about; `None` for changes applied once (AccountSync.swift:218-225).
    pub fn last_writer_key(&self) -> Option<String> {
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        match &self.change {
            AccountChange::BlockChanged { identity, .. } => Some(format!("block.{}", hex(identity))),
            AccountChange::ContactChanged(s) => Some(format!("contact.{}", hex(&s.identity))),
            AccountChange::Settings(_) => Some("settings".to_string()),
            _ => None,
        }
    }
}

// ───── The whole inner plaintext ───────────────────────────────────────

/// A decoded inner plaintext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Inner {
    /// Text; a body that is not UTF-8 is shown as `<N non-utf8 bytes>` and raises no error (ChatStore.swift `handleChatPayload`).
    Chat { text: String, was_utf8: bool },
    Ack { message_id: [u8; ID_LEN] },
    ReadReceipt { highest: [u8; ID_LEN] },
    FileChunk(Vec<u8>),
    /// Kinds 0x06, 0x07, 0x09, 0x0A and 0x11: `[16] group_id || rest`.
    Group { kind: InnerKind, group_id: [u8; ID_LEN], rest: Vec<u8> },
    GroupOp(Vec<u8>),
    ChainSeedDelivery(Chain),
    /// The body is not looked at (ChatStore.swift `handleChainRefreshRequest`).
    ChainRefreshRequest,
    Action { action: MessageAction, sent_at_ms: u64 },
    SessionRefresh { empty_body: bool },
    DeviceList(Vec<u8>),
    SentTranscript(SentTranscript),
    ReadSync(ReadSync),
    AccountSync(AccountSync),
    /// The sender's post-quantum identity certificate (docs/PROTOCOL.md 11.11), `pq::CERT_LEN` bytes.
    PqIdentity(Vec<u8>),
    /// A device list with its post-quantum attestation (docs/PROTOCOL.md 11.12), a `pq_list::ListObject`.
    PqDeviceList(Vec<u8>),
}

/// Why a plaintext is not an accepted inner message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rejection {
    /// Empty plaintext, or an unknown kind byte: the app shows "Received an unknown envelope" (ChatStore.swift handleSealedFrame).
    UnknownKind(Option<u8>),
    /// A known kind whose body fails the codec; the kind is handled and changes nothing.
    Malformed(InnerKind),
    /// A message action body the action codec refuses.
    BadAction(InnerKind, ActionError),
}

/// Decode `kind || body` with the rules each Swift handler applies before it acts.
pub fn decode_inner(plaintext: &[u8]) -> Result<Inner, Rejection> {
    let Some(&kb) = plaintext.first() else { return Err(Rejection::UnknownKind(None)) };
    let Some(kind) = InnerKind::from_byte(kb) else { return Err(Rejection::UnknownKind(Some(kb))) };
    let body = &plaintext[1..];
    let id16 = |b: &[u8]| <[u8; ID_LEN]>::try_from(b).ok();
    match kind {
        InnerKind::Chat => Ok(match foundation_utf8(body) {
            Some(text) => Inner::Chat { text: crate::text_clean::clean_text(&text), was_utf8: true },
            None => Inner::Chat { text: format!("<{} non-utf8 bytes>", body.len()), was_utf8: false },
        }),
        // handleAckPayload: exactly 16 bytes (ChatStore.swift:5358-5362).
        InnerKind::Ack => id16(body).map(|message_id| Inner::Ack { message_id }).ok_or(Rejection::Malformed(kind)),
        // handleReadReceiptPayload: exactly 16 bytes (ChatStore.swift:5300-5301).
        InnerKind::ReadReceipt => id16(body).map(|highest| Inner::ReadReceipt { highest }).ok_or(Rejection::Malformed(kind)),
        InnerKind::FileChunk => Ok(Inner::FileChunk(body.to_vec())),
        InnerKind::GroupChat | InnerKind::GroupKeyDistribution | InnerKind::GroupBootstrap | InnerKind::GroupFileChunk | InnerKind::GroupAction => {
            split_group_body(body).map(|(group_id, rest)| Inner::Group { kind, group_id, rest: rest.to_vec() }).ok_or(Rejection::Malformed(kind))
        }
        InnerKind::GroupOp => Ok(Inner::GroupOp(body.to_vec())),
        InnerKind::ChainSeedDelivery => token::decode_seed_delivery(body).map(Inner::ChainSeedDelivery).ok_or(Rejection::Malformed(kind)),
        InnerKind::ChainRefreshRequest => Ok(Inner::ChainRefreshRequest),
        InnerKind::Reply | InnerKind::Edit | InnerKind::DeleteForEveryone | InnerKind::Reaction => {
            decode_action_stamped(kb, body).map(|(action, sent_at_ms)| Inner::Action { action, sent_at_ms }).map_err(|e| Rejection::BadAction(kind, e))
        }
        InnerKind::SessionRefresh => Ok(Inner::SessionRefresh { empty_body: body.is_empty() }),
        InnerKind::DeviceList => Ok(Inner::DeviceList(body.to_vec())),
        InnerKind::SentTranscript => SentTranscript::decode(body).map(Inner::SentTranscript).ok_or(Rejection::Malformed(kind)),
        InnerKind::ReadSync => ReadSync::decode(body).map(Inner::ReadSync).ok_or(Rejection::Malformed(kind)),
        InnerKind::AccountSync => AccountSync::decode(body).map(Inner::AccountSync).ok_or(Rejection::Malformed(kind)),
        InnerKind::PqIdentity => (body.len() == pizzini_crypto_core::pq::CERT_LEN).then(|| Inner::PqIdentity(body.to_vec())).ok_or(Rejection::Malformed(kind)),
        InnerKind::PqDeviceList => (!body.is_empty() && body.len() <= 16 * 1024).then(|| Inner::PqDeviceList(body.to_vec())).ok_or(Rejection::Malformed(kind)),
    }
}

/// Encode an inner message to `kind || body`. Actions are checked by the action codec.
pub fn encode_inner(inner: &Inner) -> Result<Vec<u8>, ActionError> {
    let with = |k: InnerKind, body: &[u8]| {
        let mut v = vec![k.byte()];
        v.extend_from_slice(body);
        v
    };
    Ok(match inner {
        Inner::Chat { text, .. } => with(InnerKind::Chat, text.as_bytes()),
        Inner::Ack { message_id } => with(InnerKind::Ack, message_id),
        Inner::ReadReceipt { highest } => with(InnerKind::ReadReceipt, highest),
        Inner::FileChunk(b) => with(InnerKind::FileChunk, b),
        Inner::Group { kind, group_id, rest } => with(*kind, &join_group_body(group_id, rest)),
        Inner::GroupOp(b) => with(InnerKind::GroupOp, b),
        Inner::ChainSeedDelivery(c) => with(InnerKind::ChainSeedDelivery, &token::encode_chain(c)),
        Inner::ChainRefreshRequest => vec![InnerKind::ChainRefreshRequest.byte()],
        Inner::Action { action, sent_at_ms } => encode_action_inner(action, *sent_at_ms)?,
        Inner::SessionRefresh { .. } => vec![InnerKind::SessionRefresh.byte()],
        Inner::DeviceList(b) => with(InnerKind::DeviceList, b),
        Inner::SentTranscript(t) => with(InnerKind::SentTranscript, &t.encode()),
        Inner::ReadSync(r) => with(InnerKind::ReadSync, &r.encode()),
        Inner::AccountSync(a) => with(InnerKind::AccountSync, &a.encode()),
        Inner::PqIdentity(c) => with(InnerKind::PqIdentity, c),
        Inner::PqDeviceList(o) => with(InnerKind::PqDeviceList, o),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_round_trip_and_gap() {
        for b in 0..=255u8 {
            match InnerKind::from_byte(b) {
                Some(k) => assert_eq!(k.byte(), b),
                None => assert!(b == 0 || b == 3 || b > 0x18),
            }
        }
        assert!(InnerKind::from_byte(0x03).is_none());
    }

    #[test]
    fn emoji_basics() {
        assert!(is_valid_reaction_emoji("👍"));
        assert!(is_valid_reaction_emoji("👍🏽"));
        assert!(is_valid_reaction_emoji("1\u{FE0F}\u{20E3}"));
        assert!(!is_valid_reaction_emoji("1"));
        assert!(!is_valid_reaction_emoji("a"));
        assert!(!is_valid_reaction_emoji("👍👍"));
        assert!(!is_valid_reaction_emoji(""));
    }

    #[test]
    fn action_round_trip() {
        let a = MessageAction::Reaction { target: [9; 16], emoji: Some("🎉".into()) };
        let enc = encode_action_inner(&a, 1234).unwrap();
        assert_eq!(decode_inner(&enc), Ok(Inner::Action { action: a, sent_at_ms: 1234 }));
    }
}
