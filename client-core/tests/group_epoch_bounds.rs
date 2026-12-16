//! The epoch of a group is bounded (PROTOCOL 13.3 and 13.5): no operation, snapshot or newcomer bootstrap can park a group
//! beyond `GROUP_EPOCH_MAX`, and an admin resync cannot jump further ahead than `RESYNC_MAX_EPOCH_JUMP` or rewrite more than
//! its operator could do with operations.

use pizzini_client_core::group::*;
use libsignal_protocol::IdentityKeyPair;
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

const GID: GroupId = [7; 16];
const JUMP: u64 = RESYNC_MAX_EPOCH_JUMP;

/// A founder, B admin (created with A), C member (the local user), D admin added at epoch 2, X member added at epoch 3.
/// The group stands at epoch 3 and has no pending invitation.
struct World {
    a: Id,
    b: Id,
    c: Id,
    d: Id,
    x: Id,
    g: ChatGroup,
}

fn world() -> World {
    let (a, b, c, d, x) = (Id::new(), Id::new(), Id::new(), Id::new(), Id::new());
    let (pa, pb, pc) = (a.identity_public(), b.identity_public(), c.identity_public());
    let create = GroupOp::sign(&a, GID, 0, ZERO_PARENT_DIGEST, pa, 1_000, member_set_root(&[]), create_kind(&pa, "team", &[(pb, "B".into()), (pc, "C".into())])).unwrap();
    let mut g = ChatGroup::create_from_create(&create, &create.encoded().unwrap(), f64::MAX).unwrap();
    g.pending_invitation = false;
    let mut t = 2_000;
    let mut step = |g: &mut ChatGroup, kind: GroupOpKind| {
        t += 1;
        let op = GroupOp::sign(&a, GID, g.current_epoch + 1, g.last_op_digest, pa, t, g.member_set_root(), kind).unwrap();
        assert!(matches!(g.apply(&op), ApplyOutcome::Applied { .. }));
    };
    step(&mut g, GroupOpKind::PromoteAdmin { peer_id: pb });
    step(&mut g, GroupOpKind::AddMember { peer_id: d.identity_public(), role: GroupRole::Admin, display_name: "D".into() });
    step(&mut g, GroupOpKind::AddMember { peer_id: x.identity_public(), role: GroupRole::Member, display_name: "X".into() });
    assert_eq!(g.current_epoch, 3);
    World { a, b, c, d, x, g }
}

/// The snapshot of `w.g` that `operator` signs after `edit` changed a copy of the group (epoch and rows as the test wants).
fn snapshot(w: &World, operator: &Id, edit: &dyn Fn(&mut ChatGroup)) -> Vec<u8> {
    let mut copy = w.g.clone();
    edit(&mut copy);
    let op = operator.identity_public();
    let b = GroupBootstrap::sign(operator, &copy, op, 9_000).unwrap();
    encode_group_body(&GID, &b.encoded().unwrap())
}

fn take(w: &World, operator: &Id, payload: &[u8]) -> (Result<ApplySideEffects, ResyncDrop>, ChatGroup) {
    let mut g = w.g.clone();
    let sender = operator.identity_public();
    let local = w.c.identity_public();
    let r = evaluate_incoming_resync(payload, &sender, &local, &|p| *p == sender, &mut g);
    (r, g)
}

fn set_epoch(e: u64) -> impl Fn(&mut ChatGroup) {
    move |g| g.current_epoch = e
}

fn row_of<'a>(g: &'a mut ChatGroup, p: &Id) -> &'a mut GroupMember {
    let pid = p.identity_public();
    g.members.iter_mut().find(|m| m.peer_id == pid).unwrap()
}

#[test]
fn r1_a_jump_of_exactly_the_bound_is_taken() {
    let w = world();
    let (r, g) = take(&w, &w.a, &snapshot(&w, &w.a, &set_epoch(3 + JUMP)));
    assert!(r.is_ok());
    assert_eq!(g.current_epoch, 3 + JUMP);
}

#[test]
fn r2_one_more_than_the_bound_is_refused_and_the_group_stays() {
    let w = world();
    let (r, g) = take(&w, &w.a, &snapshot(&w, &w.a, &set_epoch(3 + JUMP + 1)));
    assert_eq!(r.unwrap_err(), ResyncDrop::EpochJumpTooLarge);
    assert_eq!((g.current_epoch, g.last_op_digest), (w.g.current_epoch, w.g.last_op_digest));
}

#[test]
fn r3_the_absolute_maximum_is_still_a_jump_too_large() {
    let w = world();
    let (r, _) = take(&w, &w.a, &snapshot(&w, &w.a, &set_epoch(GROUP_EPOCH_MAX)));
    assert_eq!(r.unwrap_err(), ResyncDrop::EpochJumpTooLarge);
}

#[test]
fn r4_an_epoch_beyond_the_maximum_is_structural_before_any_other_check() {
    let w = world();
    for e in [GROUP_EPOCH_MAX + 1, u64::MAX - 1, u64::MAX] {
        let (r, g) = take(&w, &w.a, &snapshot(&w, &w.a, &set_epoch(e)));
        assert_eq!(r.unwrap_err(), ResyncDrop::Structural, "epoch {e}");
        assert_eq!(g.current_epoch, 3);
    }
    // The absolute bound comes before "the operator is no admin here"; the jump bound comes after it.
    let promote_x = |e: u64| move |g: &mut ChatGroup| {
        g.current_epoch = e;
        g.members.iter_mut().find(|m| m.role == GroupRole::Member && m.joined_at_epoch == 3).unwrap().role = GroupRole::Admin;
    };
    let (r, _) = take(&w, &w.x, &snapshot(&w, &w.x, &promote_x(GROUP_EPOCH_MAX + 1)));
    assert_eq!(r.unwrap_err(), ResyncDrop::Structural);
    let (r, _) = take(&w, &w.x, &snapshot(&w, &w.x, &promote_x(3 + JUMP + 1)));
    assert_eq!(r.unwrap_err(), ResyncDrop::OperatorNotAdminHere);
}

#[test]
fn r5_to_r10_a_snapshot_may_not_touch_the_operator_row_or_the_admins_senior_to_him() {
    let w = world();
    // R5: D removes A.
    let (r, g) = take(&w, &w.d, &snapshot(&w, &w.d, &|g| {
        g.current_epoch = 4;
        row_of(g, &w.a).status = MemberStatus::Removed;
    }));
    assert_eq!(r.unwrap_err(), ResyncDrop::TouchesSeniors);
    assert_eq!(g.current_epoch, 3);
    // R6: A removes D (D is younger).
    let (r, g) = take(&w, &w.a, &snapshot(&w, &w.a, &|g| {
        g.current_epoch = 4;
        row_of(g, &w.d).status = MemberStatus::Removed;
    }));
    assert!(r.is_ok());
    assert_eq!(g.current_epoch, 4);
    // R7: D makes C an admin, and C joined before D.
    let (r, _) = take(&w, &w.d, &snapshot(&w, &w.d, &|g| {
        g.current_epoch = 4;
        row_of(g, &w.c).role = GroupRole::Admin;
    }));
    assert_eq!(r.unwrap_err(), ResyncDrop::TouchesSeniors);
    // R8: D writes himself older.
    let (r, _) = take(&w, &w.d, &snapshot(&w, &w.d, &|g| {
        g.current_epoch = 4;
        row_of(g, &w.d).joined_at_epoch = 0;
    }));
    assert_eq!(r.unwrap_err(), ResyncDrop::TouchesSeniors);
    // R9: B removes the younger admin D and makes the younger X an admin.
    let (r, g) = take(&w, &w.b, &snapshot(&w, &w.b, &|g| {
        g.current_epoch = 4;
        row_of(g, &w.d).status = MemberStatus::Removed;
        row_of(g, &w.x).role = GroupRole::Admin;
    }));
    assert!(r.is_ok());
    assert_eq!(g.current_epoch, 4);
    // R10: B demotes the older admin A.
    let (r, _) = take(&w, &w.b, &snapshot(&w, &w.b, &|g| {
        g.current_epoch = 4;
        row_of(g, &w.a).role = GroupRole::Member;
    }));
    assert_eq!(r.unwrap_err(), ResyncDrop::TouchesSeniors);
}

#[test]
fn a_snapshot_at_the_same_epoch_cannot_grind_the_digest_to_rewrite_seniors() {
    let w = world();
    // Same epoch, lower digest: the digest ranks it ahead, the rows of the seniors still have to match.
    let (r, _) = take(&w, &w.d, &snapshot(&w, &w.d, &|g| {
        g.last_op_digest = [0; 32];
        row_of(g, &w.a).status = MemberStatus::Removed;
    }));
    assert_eq!(r.unwrap_err(), ResyncDrop::TouchesSeniors);
}

#[test]
fn r11_a_newcomer_bootstrap_at_the_maximum_forms_a_group_and_one_beyond_does_not() {
    let w = world();
    let local = w.c.identity_public();
    let sender = w.a.identity_public();
    let wire = |e: u64| snapshot(&w, &w.a, &set_epoch(e));
    let at_max = evaluate_incoming_bootstrap(&wire(GROUP_EPOCH_MAX), &sender, &local, &|p| *p == sender, &|_| false, f64::MAX).unwrap();
    assert_eq!(at_max.current_epoch, GROUP_EPOCH_MAX);
    for e in [GROUP_EPOCH_MAX + 1, u64::MAX - 1, u64::MAX] {
        let r = evaluate_incoming_bootstrap(&wire(e), &sender, &local, &|p| *p == sender, &|_| false, f64::MAX);
        assert_eq!(r.unwrap_err(), BootstrapDrop::Structural, "epoch {e}");
    }
}

#[test]
fn r12_a_group_at_the_maximum_takes_no_further_op_and_an_op_beyond_it_is_never_parked() {
    let w = world();
    let pa = w.a.identity_public();
    // At the maximum: exhausted, whatever the op's epoch.
    let local = w.c.identity_public();
    let sender = pa;
    let payload = snapshot(&w, &w.a, &set_epoch(GROUP_EPOCH_MAX));
    let mut parked = evaluate_incoming_bootstrap(&payload, &sender, &local, &|p| *p == sender, &|_| false, f64::MAX).unwrap();
    parked.pending_invitation = false;
    let (head, root) = (parked.last_op_digest, parked.member_set_root());
    let rename_at = |epoch: u64| GroupOp::sign(&w.a, GID, epoch, head, pa, 7_000, root, GroupOpKind::Rename { new_name: "n".into() }).unwrap();
    assert_eq!(parked.apply(&rename_at(GROUP_EPOCH_MAX)), ApplyOutcome::RejectedMalformed("group epoch exhausted".into()));
    // The range check comes first: an op beyond the maximum is out of range even at a group parked on it.
    assert_eq!(parked.apply(&rename_at(GROUP_EPOCH_MAX + 1)), ApplyOutcome::RejectedMalformed("epoch out of range".into()));
    // Beyond the maximum on a young group: malformed, not queued as a future op.
    let mut g = w.g.clone();
    let far = GroupOp::sign(&w.a, GID, GROUP_EPOCH_MAX + 1, g.last_op_digest, pa, 7_001, g.member_set_root(), GroupOpKind::Rename { new_name: "n".into() }).unwrap();
    assert_eq!(g.apply(&far), ApplyOutcome::RejectedMalformed("epoch out of range".into()));
    assert!(g.pending_ops.is_empty());
    // The last epoch itself is still a future op for a young group (parked, not refused as out of range).
    let last = GroupOp::sign(&w.a, GID, GROUP_EPOCH_MAX, g.last_op_digest, pa, 7_002, g.member_set_root(), GroupOpKind::Rename { new_name: "n".into() }).unwrap();
    assert_ne!(g.apply(&last), ApplyOutcome::RejectedMalformed("epoch out of range".into()));
}
