//! Names and text from other people are cleaned before they enter the state: group and member names through Create,
//! AddMember, Rename, a newcomer bootstrap and an admin resync, message text through the inner envelope and the
//! reply and edit actions. The signed bytes stay as they were sent (the op digest is computed over them).

use libsignal_protocol::IdentityKeyPair;
use pizzini_client_core::envelope::{decode_action_stamped, decode_inner, encode_action_body, Inner, InnerKind, MessageAction};
use pizzini_client_core::group::*;
use pizzini_client_core::text_clean::{FALLBACK_GROUP_NAME, FALLBACK_MEMBER_NAME, MAX_NAME_GRAPHEMES};
use rand::TryRngCore as _;

struct Id {
    kp: IdentityKeyPair,
}

impl Id {
    fn new() -> Self {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        Self { kp: IdentityKeyPair::generate(&mut rng) }
    }
}

impl GroupSigner for Id {
    fn identity_public(&self) -> PeerId {
        self.kp.public_key().serialize().to_vec().try_into().unwrap()
    }
    fn sign_identity_v2(&self, tag: &[u8], payload: &[u8]) -> Option<Signature> {
        let mut m = (tag.len() as u16).to_be_bytes().to_vec();
        m.extend_from_slice(tag);
        m.extend_from_slice(payload);
        let mut rng = rand::rngs::OsRng.unwrap_err();
        self.kp.private_key().calculate_signature(&m, &mut rng).ok()?.to_vec().try_into().ok()
    }
}

const GID: GroupId = [9; 16];

fn zalgo() -> String {
    let mut s = String::from("Eve");
    for i in 0..300u32 {
        s.push(char::from_u32(0x300 + i % 0x70).unwrap());
    }
    s
}

fn hostile_name() -> String {
    format!("\u{202E}\u{200B}{}\0{}", zalgo(), "x".repeat(60_000))
}

fn group_with(a: &Id, b: &Id, name: &str, b_name: &str) -> ChatGroup {
    let (pa, pb) = (a.identity_public(), b.identity_public());
    let create = GroupOp::sign(a, GID, 0, ZERO_PARENT_DIGEST, pa, 1_000, member_set_root(&[]), create_kind(&pa, name, &[(pb, b_name.into())])).unwrap();
    ChatGroup::create_from_create(&create, &create.encoded().unwrap(), f64::MAX).unwrap()
}

fn assert_clean(name: &str) {
    assert!(!name.contains('\0') && !name.contains('\u{202E}') && !name.contains('\u{200B}'), "{name:?}");
    assert!(name.chars().count() <= MAX_NAME_GRAPHEMES * 4, "{} chars", name.chars().count());
    let marks = name.chars().filter(|c| ('\u{300}'..='\u{36F}').contains(c)).count();
    assert!(marks <= 3, "{marks} marks");
}

#[test]
fn create_cleans_the_group_name_and_the_member_names() {
    let (a, b) = (Id::new(), Id::new());
    let g = group_with(&a, &b, &hostile_name(), &hostile_name());
    assert_clean(&g.display_name);
    assert!(g.display_name.starts_with("Eve"));
    for m in &g.members {
        assert_clean(&m.display_name);
    }
    // The creator's own row is empty by design and stays empty.
    let pa = a.identity_public();
    assert_eq!(g.members.iter().find(|m| m.peer_id == pa).unwrap().display_name, "");
}

#[test]
fn a_name_made_of_invisible_characters_gets_the_replacement() {
    let (a, b) = (Id::new(), Id::new());
    let g = group_with(&a, &b, "\u{202E}\u{200B}\0", "\u{200B}");
    assert_eq!(g.display_name, FALLBACK_GROUP_NAME);
    let pb = b.identity_public();
    assert_eq!(g.members.iter().find(|m| m.peer_id == pb).unwrap().display_name, FALLBACK_MEMBER_NAME);
}

#[test]
fn rename_and_add_member_clean_what_they_take_over() {
    let (a, b, c) = (Id::new(), Id::new(), Id::new());
    let pa = a.identity_public();
    let mut g = group_with(&a, &b, "team", "B");
    g.pending_invitation = false;
    let op = GroupOp::sign(&a, GID, g.current_epoch + 1, g.last_op_digest, pa, 2_000, g.member_set_root(), GroupOpKind::Rename { new_name: hostile_name() }).unwrap();
    assert!(matches!(g.apply(&op), ApplyOutcome::Applied { .. }));
    assert_clean(&g.display_name);
    assert!(g.display_name.starts_with("Eve"));
    let op = GroupOp::sign(&a, GID, g.current_epoch + 1, g.last_op_digest, pa, 2_001, g.member_set_root(), GroupOpKind::AddMember { peer_id: c.identity_public(), role: GroupRole::Member, display_name: hostile_name() }).unwrap();
    assert!(matches!(g.apply(&op), ApplyOutcome::Applied { .. }));
    let pc = c.identity_public();
    assert_clean(&g.members.iter().find(|m| m.peer_id == pc).unwrap().display_name);
}

#[test]
fn a_newcomer_bootstrap_and_an_admin_resync_clean_the_names() {
    let (a, b) = (Id::new(), Id::new());
    let (pa, pb) = (a.identity_public(), b.identity_public());
    let mut g = group_with(&a, &b, "team", "B");
    g.pending_invitation = false;
    let mut raw = g.clone();
    raw.display_name = hostile_name();
    for m in raw.members.iter_mut() {
        m.display_name = hostile_name();
    }
    let boot = GroupBootstrap::sign(&a, &raw, pa, 9_000).unwrap();
    let fresh = boot.into_chat_group(&pb, f64::MAX).unwrap();
    assert_clean(&fresh.display_name);
    assert!(fresh.members.iter().all(|m| m.display_name.is_empty() || m.display_name.starts_with("Eve")));
    for m in &fresh.members {
        assert_clean(&m.display_name);
    }

    // The same snapshot as an admin resync of a group the local user already holds.
    raw.current_epoch = g.current_epoch + 1;
    let payload = encode_group_body(&GID, &GroupBootstrap::sign(&a, &raw, pa, 9_000).unwrap().encoded().unwrap());
    let mut held = g.clone();
    let r = evaluate_incoming_resync(&payload, &pa, &pb, &|p| *p == pa, &mut held);
    assert!(r.is_ok(), "{r:?}");
    assert_clean(&held.display_name);
    for m in &held.members {
        assert_clean(&m.display_name);
    }
}

#[test]
fn received_chat_text_loses_nul_and_stacked_marks() {
    let mut plaintext = vec![InnerKind::Chat.byte()];
    plaintext.extend_from_slice(format!("ok\0Rest {}", zalgo()).as_bytes());
    let Inner::Chat { text, was_utf8 } = decode_inner(&plaintext).unwrap() else { panic!("not a chat") };
    assert!(was_utf8 && text.starts_with("okRest Eve") && !text.contains('\0'));
    assert!(text.chars().filter(|c| ('\u{300}'..='\u{36F}').contains(c)).count() <= 3);
}

#[test]
fn received_reply_and_edit_text_are_cleaned() {
    for action in [MessageAction::Reply { target: [1; 16], text: String::new() }, MessageAction::Edit { target: [1; 16], text: String::new() }] {
        let mut body = encode_action_body(&MessageAction::Reaction { target: [1; 16], emoji: None }, 5).unwrap();
        // Same head (target, stamp), then the text of the action under test.
        body.truncate(24);
        body.extend_from_slice(format!("a\0b{}", zalgo()).as_bytes());
        let (decoded, _) = decode_action_stamped(action.kind().byte(), &body).unwrap();
        let (MessageAction::Reply { text, .. } | MessageAction::Edit { text, .. }) = decoded else { panic!("wrong action") };
        assert!(text.starts_with("abEve") && !text.contains('\0'));
        assert!(text.chars().filter(|c| ('\u{300}'..='\u{36F}').contains(c)).count() <= 3);
    }
}
