//! The operation chain fork rule, the queue lanes and the admin resync (PROTOCOL 13.3 and 13.5), as pure state machine tests:
//! two admins that sign at the same epoch converge on one chain in any order of arrival, the removal of an admin outranks
//! whatever he signs at the same epoch, a flood of ops signed by throwaway keys does not displace a genuine parked op, and a
//! signed snapshot heals a group that forked where the rule cannot (no state to go back to).

use libsignal_protocol::IdentityKeyPair;
use pizzini_client_core::envelope::{AccountChange, AccountSync};
use pizzini_client_core::group::*;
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

/// A group at epoch 1 with admins a and b and member c, as `a` sees it. Returns the ops that built it too.
fn base(a: &Id, b: &Id, c: &Id) -> (ChatGroup, Vec<GroupOp>) {
    let (pa, pb, pc) = (a.identity_public(), b.identity_public(), c.identity_public());
    let create = GroupOp::sign(a, GID, 0, ZERO_PARENT_DIGEST, pa, 1_000, member_set_root(&[]), create_kind(&pa, "team", &[(pb, "B".into()), (pc, "C".into())])).unwrap();
    let mut g = ChatGroup::create_from_create(&create, &create.encoded().unwrap()).unwrap();
    g.pending_invitation = false;
    let promote = GroupOp::sign(a, GID, 1, g.last_op_digest, pa, 1_001, g.member_set_root(), GroupOpKind::PromoteAdmin { peer_id: pb }).unwrap();
    assert_eq!(g.apply(&promote), ApplyOutcome::Applied { epoch: 1 });
    (g, vec![create, promote])
}

fn rename(who: &Id, g: &ChatGroup, epoch: u64, parent: Digest, root: Digest, name: &str, ts: u64) -> GroupOp {
    GroupOp::sign(who, g.id, epoch, parent, who.identity_public(), ts, root, GroupOpKind::Rename { new_name: name.into() }).unwrap()
}

fn apply(g: &mut ChatGroup, op: &GroupOp) -> (ApplyOutcome, ApplySideEffects) {
    let mut sx = ApplySideEffects::default();
    let out = g.apply_with(op, &mut sx);
    (out, sx)
}

fn digest(op: &GroupOp) -> Digest {
    op.digest().unwrap()
}

/// Two renames at epoch 2 with the same parent, the lower digest first.
fn contest(a: &Id, b: &Id, g: &ChatGroup) -> (GroupOp, GroupOp) {
    let x = rename(a, g, 2, g.last_op_digest, g.member_set_root(), "from a", 2_000);
    let y = rename(b, g, 2, g.last_op_digest, g.member_set_root(), "from b", 2_001);
    if fork_rank(&x.kind, &digest(&x)) < fork_rank(&y.kind, &digest(&y)) {
        (x, y)
    } else {
        (y, x)
    }
}

#[test]
fn two_admins_at_one_epoch_converge_in_both_orders() {
    for _ in 0..8 {
        let (a, b, c) = (Id::new(), Id::new(), Id::new());
        let (g0, _) = base(&a, &b, &c);
        let (winner, loser) = contest(&a, &b, &g0);
        // Winner first: the loser changes nothing and is not an equivocation.
        let mut first = g0.clone();
        assert_eq!(apply(&mut first, &winner).0, ApplyOutcome::Applied { epoch: 2 });
        let (out, sx) = apply(&mut first, &loser);
        assert_eq!(out, ApplyOutcome::RejectedLostFork { epoch: 2 });
        assert_eq!(sx.equivocation_epoch, None);
        // Loser first: the winner takes its place, and the loser is reported as taken back.
        let mut second = g0.clone();
        assert_eq!(apply(&mut second, &loser).0, ApplyOutcome::Applied { epoch: 2 });
        let (out, sx) = apply(&mut second, &winner);
        assert_eq!(out, ApplyOutcome::Applied { epoch: 2 });
        assert_eq!(sx.reorg_epoch, Some(2));
        assert_eq!(sx.undone_ops, vec![loser.encoded().unwrap()]);
        assert_eq!((first.current_epoch, first.last_op_digest, first.display_name.clone()), (second.current_epoch, second.last_op_digest, second.display_name.clone()));
        assert_eq!(first.members, second.members);
        assert_eq!(first.recent_op_digests, second.recent_op_digests);
        // The chain goes on from the winner on both.
        let next = rename(&a, &first, 3, first.last_op_digest, first.member_set_root(), "later", 3_000);
        assert_eq!(apply(&mut first, &next).0, ApplyOutcome::Applied { epoch: 3 });
        assert_eq!(apply(&mut second, &next).0, ApplyOutcome::Applied { epoch: 3 });
        assert_eq!(first.last_op_digest, second.last_op_digest);
    }
}

#[test]
fn the_losing_branch_is_taken_back_with_everything_built_on_it() {
    let (a, b, c) = (Id::new(), Id::new(), Id::new());
    let (g0, _) = base(&a, &b, &c);
    let (winner, loser) = contest(&a, &b, &g0);
    let mut g = g0.clone();
    assert_eq!(apply(&mut g, &loser).0, ApplyOutcome::Applied { epoch: 2 });
    // Two more ops on top of the loser, by admin a (rename) and the member rows changed by a promotion.
    let on_top = rename(&a, &g, 3, g.last_op_digest, g.member_set_root(), "on the loser", 4_000);
    assert_eq!(apply(&mut g, &on_top).0, ApplyOutcome::Applied { epoch: 3 });
    let more = GroupOp::sign(&a, GID, 4, g.last_op_digest, a.identity_public(), 4_001, g.member_set_root(), GroupOpKind::PromoteAdmin { peer_id: c.identity_public() }).unwrap();
    assert_eq!(apply(&mut g, &more).0, ApplyOutcome::Applied { epoch: 4 });
    assert_eq!(g.role_of(&c.identity_public()), Some(GroupRole::Admin));
    let (out, sx) = apply(&mut g, &winner);
    assert_eq!(out, ApplyOutcome::Applied { epoch: 2 });
    assert_eq!(sx.undone_ops, vec![loser.encoded().unwrap(), on_top.encoded().unwrap(), more.encoded().unwrap()]);
    assert_eq!((g.current_epoch, g.last_op_digest), (2, digest(&winner)));
    assert_eq!(g.role_of(&c.identity_public()), Some(GroupRole::Member), "the promotion on the loser is gone");
    assert_eq!(g.recent_op_digests.get(&3), None);
    // A late op built on the loser is dropped without a warning, not reported as an equivocation.
    let late = rename(&a, &g, 3, digest(&loser), g.member_set_root(), "late", 5_000);
    let (out, sx) = apply(&mut g, &late);
    assert_eq!(out, ApplyOutcome::RejectedLostFork { epoch: 3 });
    assert_eq!(sx.equivocation_epoch, None);
    // An op on a parent nobody ever saw is still an equivocation.
    let stranger = rename(&c, &g, 3, [9; 32], g.member_set_root(), "stranger", 5_001);
    assert_eq!(apply(&mut g, &stranger).0, ApplyOutcome::RejectedEquivocation { epoch: 3 });
}

/// The reissue of a taken back op can reach a member before the winner does: it holds the loser at epoch 2 and now sees an op
/// of the same operator at epoch 3 on the winner's digest. Dropping it as an equivocation left that member one epoch behind
/// for good (the CI flake of PizziniGroupsTest.twoAdminsAtTheSameEpochEndOnOneChain); it is parked and applies on the winner.
#[test]
fn a_reissue_that_arrives_before_the_winner_is_parked_and_applies_on_it() {
    for _ in 0..8 {
        let (a, b, c) = (Id::new(), Id::new(), Id::new());
        let (g0, _) = base(&a, &b, &c);
        let (winner, loser) = contest(&a, &b, &g0);
        let (loser_by, other) = if loser.operator_identity == a.identity_public() { (&a, &b) } else { (&b, &a) };
        let mut at_winner = g0.clone();
        assert_eq!(apply(&mut at_winner, &winner).0, ApplyOutcome::Applied { epoch: 2 });
        let again = rename(loser_by, &at_winner, 3, digest(&winner), at_winner.member_set_root(), "again", 3_000);
        // A member holds the loser, then gets the reissue, then the winner.
        let mut g = g0.clone();
        assert_eq!(apply(&mut g, &loser).0, ApplyOutcome::Applied { epoch: 2 });
        let (out, sx) = apply(&mut g, &again);
        assert_eq!(out, ApplyOutcome::Queued { epoch: 3 });
        assert_eq!(sx.equivocation_epoch, None);
        let (out, _) = apply(&mut g, &winner);
        assert_eq!(out, ApplyOutcome::Applied { epoch: 2 });
        assert_eq!((g.current_epoch, g.display_name.as_str(), g.last_op_digest), (3, "again", digest(&again)));
        assert!(g.pending_ops.is_empty());
        // Somebody else's op on an unknown parent is still an equivocation.
        let mut h = g0.clone();
        assert_eq!(apply(&mut h, &loser).0, ApplyOutcome::Applied { epoch: 2 });
        let stranger = rename(other, &h, 3, digest(&winner), h.member_set_root(), "stranger", 3_001);
        assert_eq!(apply(&mut h, &stranger).0, ApplyOutcome::RejectedEquivocation { epoch: 3 });
    }
}

#[test]
fn taking_away_authority_outranks_anything_signed_at_the_same_epoch() {
    for _ in 0..8 {
        let (a, b, c) = (Id::new(), Id::new(), Id::new());
        let (g0, _) = base(&a, &b, &c);
        // a removes b; b renames at the same epoch. Whatever the digests say, the removal wins.
        let removal = GroupOp::sign(&a, GID, 2, g0.last_op_digest, a.identity_public(), 2_000, g0.member_set_root(), GroupOpKind::RemoveMember { peer_id: b.identity_public() }).unwrap();
        let rename_b = rename(&b, &g0, 2, g0.last_op_digest, g0.member_set_root(), "b stays", 2_001);
        let mut one = g0.clone();
        assert_eq!(apply(&mut one, &removal).0, ApplyOutcome::Applied { epoch: 2 });
        assert_eq!(apply(&mut one, &rename_b).0, ApplyOutcome::RejectedLostFork { epoch: 2 });
        let mut two = g0.clone();
        assert_eq!(apply(&mut two, &rename_b).0, ApplyOutcome::Applied { epoch: 2 });
        let (out, sx) = apply(&mut two, &removal);
        assert_eq!(out, ApplyOutcome::Applied { epoch: 2 });
        assert_eq!(sx.reorg_epoch, Some(2));
        assert_eq!(one.last_op_digest, two.last_op_digest);
        assert!(two.members.iter().any(|m| m.peer_id == b.identity_public() && m.status == MemberStatus::Removed));
    }
}

#[test]
fn a_contesting_op_that_does_not_apply_changes_nothing() {
    let (a, b, c) = (Id::new(), Id::new(), Id::new());
    let (g0, _) = base(&a, &b, &c);
    // c is no admin: a rename of c at epoch 2 with a lower rank than ours must not take our op back. Both ops are made fresh
    // on every try, so each try finds a lower one with probability 1/2 (a fixed `ours` with a very small digest made the old
    // loop fail its bound about once in 65 runs; the Swift twin failed in CI on 2026-12-03).
    let (ours, by_c) = (0..64u64)
        .map(|i| {
            let ours = rename(&a, &g0, 2, g0.last_op_digest, g0.member_set_root(), &format!("ours {i}"), 2_000 + i);
            let by_c = rename(&c, &g0, 2, g0.last_op_digest, g0.member_set_root(), &format!("c {i}"), 3_000 + i);
            (ours, by_c)
        })
        .find(|(ours, by_c)| digest(by_c) < digest(ours))
        .expect("a lower digest within 64 fresh pairs");
    let mut g = g0.clone();
    assert_eq!(apply(&mut g, &ours).0, ApplyOutcome::Applied { epoch: 2 });
    let before = g.clone();
    let (out, sx) = apply(&mut g, &by_c);
    assert_eq!(out, ApplyOutcome::RejectedAuthorization);
    assert_eq!(sx.reorg_epoch, None);
    assert_eq!((g.current_epoch, g.last_op_digest, g.display_name.clone(), g.members.clone()), (before.current_epoch, before.last_op_digest, before.display_name.clone(), before.members.clone()));
    // A forged signature is refused before any epoch logic.
    let mut forged = rename(&b, &g0, 2, g0.last_op_digest, g0.member_set_root(), "forged", 3_999);
    forged.signature[5] ^= 1;
    assert_eq!(apply(&mut g, &forged).0, ApplyOutcome::RejectedSignature);
}

#[test]
fn without_the_state_to_go_back_to_a_contest_stays_an_equivocation() {
    let (a, b, c) = (Id::new(), Id::new(), Id::new());
    let (g0, _) = base(&a, &b, &c);
    let (winner, loser) = contest(&a, &b, &g0);
    let mut g = g0.clone();
    assert_eq!(apply(&mut g, &loser).0, ApplyOutcome::Applied { epoch: 2 });
    // After a restart the undo points are gone (they are memory only, never stored).
    g.undo = UndoLog::default();
    let (out, sx) = apply(&mut g, &winner);
    assert_eq!(out, ApplyOutcome::RejectedEquivocation { epoch: 2 });
    assert_eq!(sx.equivocation_epoch, Some(2));
    // More than UNDO_DEPTH ops later the contested epoch is out of reach too.
    let mut h = g0.clone();
    assert_eq!(apply(&mut h, &loser).0, ApplyOutcome::Applied { epoch: 2 });
    for i in 0..(UNDO_DEPTH as u64 + 1) {
        let n = rename(&a, &h, h.current_epoch + 1, h.last_op_digest, h.member_set_root(), &format!("n{i}"), 6_000 + i);
        assert!(matches!(apply(&mut h, &n).0, ApplyOutcome::Applied { .. }));
    }
    assert_eq!(apply(&mut h, &winner).0, ApplyOutcome::RejectedEquivocation { epoch: 2 });
}

#[test]
fn a_flood_of_throwaway_key_ops_does_not_displace_a_genuine_parked_op() {
    let (a, b, c) = (Id::new(), Id::new(), Id::new());
    let (g0, _) = base(&a, &b, &c);
    let mut g = g0.clone();
    // The genuine op for epoch 4 arrives before epoch 3 (a member's rotation, signed by member c).
    let genuine = GroupOp::sign(&c, GID, 4, [1; 32], c.identity_public(), 9_000, [2; 32], GroupOpKind::RotateSenderKey { new_distribution_id: [3; 16] }).unwrap();
    assert_eq!(apply(&mut g, &genuine).0, ApplyOutcome::Queued { epoch: 4 });
    assert_eq!(g.pending_ops.len(), 1);
    // 3000 ops of throwaway keys, 300 keys with 10 ops each, then a genuine op of admin b.
    for _ in 0..300 {
        let t = Id::new();
        for e in 0..10u64 {
            let op = GroupOp::sign(&t, GID, 5 + e, [1; 32], t.identity_public(), e, [2; 32], GroupOpKind::Rename { new_name: format!("flood {e}") }).unwrap();
            assert_eq!(apply(&mut g, &op).0, ApplyOutcome::Queued { epoch: 5 + e }, "queued is reported even when the queue refused it");
        }
    }
    let unknown = g.pending_ops.iter().filter_map(|x| GroupOp::decode(x)).filter(|o| !g.operator_may_queue(o)).count();
    assert!(unknown <= PENDING_UNKNOWN_OPERATOR_OPS_CAP, "the flood took {unknown} slots");
    assert!(g.pending_ops.len() <= PENDING_UNKNOWN_OPERATOR_OPS_CAP + 1);
    assert!(g.pending_ops.iter().any(|x| x == &genuine.encoded().unwrap()), "the genuine op is still parked");
    let by_b = GroupOp::sign(&b, GID, 6, [1; 32], b.identity_public(), 9_001, [2; 32], GroupOpKind::Rename { new_name: "genuine".into() }).unwrap();
    let before = g.pending_ops.len();
    assert_eq!(apply(&mut g, &by_b).0, ApplyOutcome::Queued { epoch: 6 });
    assert_eq!(g.pending_ops.len(), before + 1, "a member's op still finds a slot after the flood");
}

#[test]
fn a_member_added_in_the_gap_can_still_have_ops_parked_in_the_small_lane() {
    let (a, b, c) = (Id::new(), Id::new(), Id::new());
    let (g0, _) = base(&a, &b, &c);
    let d = Id::new();
    let mut g = g0.clone();
    // d, added at epoch 3 (not seen yet), renames at epoch 6: parked in the lane for keys the group does not know yet.
    for e in 6..13u64 {
        let by_d = rename(&d, &g0, e, [1; 32], [2; 32], "by d", 7_000 + e);
        assert_eq!(apply(&mut g, &by_d).0, ApplyOutcome::Queued { epoch: e });
    }
    assert_eq!(g.pending_ops.len(), PENDING_UNKNOWN_PER_OPERATOR_CAP, "four per unknown key");
    // Once the AddMember of an admin is parked too, d is a known operator and the large lane takes him.
    let add_d = GroupOp::sign(&a, GID, 4, [1; 32], a.identity_public(), 7_200, [2; 32], GroupOpKind::AddMember { peer_id: d.identity_public(), role: GroupRole::Member, display_name: "D".into() }).unwrap();
    assert_eq!(apply(&mut g, &add_d).0, ApplyOutcome::Queued { epoch: 4 });
    let again = rename(&d, &g0, 13, [1; 32], [2; 32], "known now", 7_300);
    assert_eq!(apply(&mut g, &again).0, ApplyOutcome::Queued { epoch: 13 });
    assert_eq!(g.pending_ops.len(), PENDING_UNKNOWN_PER_OPERATOR_CAP + 2);
    // An AddMember of a plain member opens nothing.
    let e = Id::new();
    let add_e = GroupOp::sign(&c, GID, 5, [1; 32], c.identity_public(), 7_400, [2; 32], GroupOpKind::AddMember { peer_id: e.identity_public(), role: GroupRole::Member, display_name: "E".into() }).unwrap();
    assert_eq!(apply(&mut g, &add_e).0, ApplyOutcome::Queued { epoch: 5 });
    let by_e = rename(&e, &g0, 14, [1; 32], [2; 32], "e", 7_500);
    assert_eq!(apply(&mut g, &by_e).0, ApplyOutcome::Queued { epoch: 14 });
    assert!(!g.operator_may_queue(&by_e), "e is named by the AddMember of a member, not of an admin");
}

// ───── resync ─────

fn snapshot_body(signer: &Id, g: &ChatGroup) -> Vec<u8> {
    let b = GroupBootstrap::sign(signer, g, signer.identity_public(), 9_999).unwrap();
    encode_group_body(&g.id, &b.encoded().unwrap())
}

#[test]
fn a_resync_heals_a_group_that_forked_and_keeps_the_local_chains() {
    let (a, b, c) = (Id::new(), Id::new(), Id::new());
    let (g0, _) = base(&a, &b, &c);
    let (winner, loser) = contest(&a, &b, &g0);
    // a took the winner, c the loser; c lost its undo points (a restart), so for the fork rule the split is permanent.
    let mut ga = g0.clone();
    apply(&mut ga, &winner);
    let mut gc = g0.clone();
    apply(&mut gc, &loser);
    gc.undo = UndoLog::default();
    gc.set_member_dist_id([4; 16], &b.identity_public());
    gc.my_current_distribution_id = Some([5; 16]);
    gc.pending_invitation = false;
    assert_ne!(ga.last_op_digest, gc.last_op_digest);
    assert_eq!(apply(&mut gc, &winner).0, ApplyOutcome::RejectedEquivocation { epoch: 2 });
    let (pa, pb, pc) = (a.identity_public(), b.identity_public(), c.identity_public());
    // The loser's side cannot pull the winner's side over: its snapshot is not newer (same epoch, higher digest).
    let from_b = snapshot_body(&b, &gc);
    assert_eq!(evaluate_incoming_resync(&from_b, &pb, &pa, &|p| *p == pb, &mut ga.clone()).unwrap_err(), ResyncDrop::NotNewer);
    // The winner's snapshot heals c.
    let body = snapshot_body(&a, &ga);
    let sx = evaluate_incoming_resync(&body, &pa, &pc, &|p| *p == pa, &mut gc).unwrap();
    assert_eq!((gc.current_epoch, gc.last_op_digest, gc.display_name.clone()), (ga.current_epoch, ga.last_op_digest, ga.display_name.clone()));
    assert_eq!(gc.members.len(), ga.members.len());
    assert_eq!(gc.my_current_distribution_id, Some([5; 16]), "the own chain stays");
    assert_eq!(gc.current_dist_id(&pb, 1), Some([4; 16]), "the chain of a member who stays is kept");
    assert_eq!(gc.recent_op_digests.len(), 1);
    assert!(!sx.request_self_chain_clear && sx.new_active_members.is_empty());
    // The chain goes on from the snapshot: the next op of a applies on both.
    let next = rename(&a, &ga, 3, ga.last_op_digest, ga.member_set_root(), "after the heal", 9_100);
    assert_eq!(apply(&mut ga, &next).0, ApplyOutcome::Applied { epoch: 3 });
    assert_eq!(apply(&mut gc, &next).0, ApplyOutcome::Applied { epoch: 3 });
    assert_eq!(ga.last_op_digest, gc.last_op_digest);
    // A second copy of the snapshot is a no-op.
    assert_eq!(evaluate_incoming_resync(&body, &pa, &pc, &|p| *p == pa, &mut gc).unwrap_err(), ResyncDrop::NotNewer);
}

#[test]
fn a_resync_is_taken_from_an_admin_we_know_and_only_when_it_outranks_our_state() {
    let (a, b, c) = (Id::new(), Id::new(), Id::new());
    let (g0, _) = base(&a, &b, &c);
    let (pa, pb, pc) = (a.identity_public(), b.identity_public(), c.identity_public());
    // a is ahead by two renames.
    let mut ga = g0.clone();
    for i in 0..2u64 {
        let r = rename(&a, &ga, ga.current_epoch + 1, ga.last_op_digest, ga.member_set_root(), &format!("r{i}"), 8_000 + i);
        apply(&mut ga, &r);
    }
    let body = snapshot_body(&a, &ga);
    let contact = |p: &PeerId| *p == pa;
    // c holds the older state and takes it.
    let mut gc = g0.clone();
    let sx = evaluate_incoming_resync(&body, &pa, &pc, &contact, &mut gc).unwrap();
    assert_eq!((gc.current_epoch, gc.display_name.clone()), (3, "r1".to_string()));
    assert!(sx.new_active_members.is_empty());
    // Refusals, in check order.
    let mut gc = g0.clone();
    assert_eq!(evaluate_incoming_resync(&body[..10], &pa, &pc, &contact, &mut gc).unwrap_err(), ResyncDrop::MalformedBody);
    assert_eq!(evaluate_incoming_resync(&body, &pb, &pc, &contact, &mut gc).unwrap_err(), ResyncDrop::SenderNotOperator);
    assert_eq!(evaluate_incoming_resync(&body, &pa, &pc, &|_| false, &mut gc).unwrap_err(), ResyncDrop::OperatorNotContact);
    let mut tampered = body.clone();
    let n = tampered.len();
    tampered[n - 3] ^= 1;
    assert_eq!(evaluate_incoming_resync(&tampered, &pa, &pc, &contact, &mut gc).unwrap_err(), ResyncDrop::BadSignature);
    // c is not an admin: his snapshot is refused by an operator check in the snapshot itself.
    let by_c = snapshot_body(&c, &ga);
    assert_eq!(evaluate_incoming_resync(&by_c, &pc, &pa, &|p| *p == pc, &mut ga.clone()).unwrap_err(), ResyncDrop::OperatorNotActiveAdmin);
    // An admin of the snapshot who is no admin in OUR state (we removed him): refused.
    let mut removed_here = g0.clone();
    let rm = GroupOp::sign(&a, GID, 2, removed_here.last_op_digest, pa, 8_500, removed_here.member_set_root(), GroupOpKind::RemoveMember { peer_id: pb }).unwrap();
    assert_eq!(apply(&mut removed_here, &rm).0, ApplyOutcome::Applied { epoch: 2 });
    let mut gb = g0.clone();
    let r = rename(&b, &gb, 2, gb.last_op_digest, gb.member_set_root(), "b's", 8_501);
    apply(&mut gb, &r);
    let from_b = snapshot_body(&b, &gb);
    assert_eq!(evaluate_incoming_resync(&from_b, &pb, &pc, &|p| *p == pb, &mut removed_here).unwrap_err(), ResyncDrop::OperatorNotAdminHere);
    // A snapshot that does not list us is refused, and an older one is not newer.
    let mut gc = ga.clone();
    let older = snapshot_body(&a, &g0);
    assert_eq!(evaluate_incoming_resync(&older, &pa, &pc, &contact, &mut gc).unwrap_err(), ResyncDrop::NotNewer);
}

#[test]
fn a_resync_that_removes_the_local_user_asks_for_the_chain_to_go() {
    let (a, b, c) = (Id::new(), Id::new(), Id::new());
    let (g0, _) = base(&a, &b, &c);
    let (pa, pc) = (a.identity_public(), c.identity_public());
    let mut ga = g0.clone();
    let rm = GroupOp::sign(&a, GID, 2, ga.last_op_digest, pa, 9_000, ga.member_set_root(), GroupOpKind::RemoveMember { peer_id: pc }).unwrap();
    apply(&mut ga, &rm);
    let body = snapshot_body(&a, &ga);
    let mut gc = g0.clone();
    gc.my_current_distribution_id = Some([1; 16]);
    let sx = evaluate_incoming_resync(&body, &pa, &pc, &|p| *p == pa, &mut gc).unwrap();
    assert!(sx.request_self_chain_clear);
    assert!(gc.members.iter().any(|m| m.peer_id == pc && m.status == MemberStatus::Removed));
    // Someone removed while we stay: rotate the own chain.
    let mut gb = g0.clone();
    gb.my_current_distribution_id = Some([1; 16]);
    let pb = b.identity_public();
    let sx = evaluate_incoming_resync(&body, &pa, &pb, &|p| *p == pa, &mut gb).unwrap();
    assert!(sx.request_self_rotation && !sx.request_self_chain_clear);
}

// ───── the request of a device other than 1 ─────

#[test]
fn an_op_request_survives_its_codec_and_refuses_what_is_no_request() {
    let (a, b, _c) = (Id::new(), Id::new(), Id::new());
    let (pa, pb) = (a.identity_public(), b.identity_public());
    for kind in [
        create_kind(&pa, "team", &[(pb, "B".into())]),
        GroupOpKind::AddMember { peer_id: pb, role: GroupRole::Member, display_name: "B".into() },
        GroupOpKind::RemoveMember { peer_id: pb },
        GroupOpKind::Rename { new_name: "x".into() },
        GroupOpKind::PromoteAdmin { peer_id: pb },
        GroupOpKind::DemoteAdmin { peer_id: pb },
    ] {
        let s = AccountSync { stamp_millis: 5, change: AccountChange::GroupOpRequest { group_id: GID, request_id: [3; 16], kind } };
        let bytes = s.encode();
        assert_eq!(bytes[1], 0x09);
        assert_eq!(AccountSync::decode(&bytes), Some(s));
        // Every cut and a trailing byte are refused.
        for cut in 0..bytes.len() {
            assert_eq!(AccountSync::decode(&bytes[..cut]), None, "cut {cut}");
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(AccountSync::decode(&longer), None);
    }
    // A RotateSenderKey (kind 7) and an unknown kind are no requests.
    let mut rot = AccountSync { stamp_millis: 5, change: AccountChange::GroupOpRequest { group_id: GID, request_id: [3; 16], kind: GroupOpKind::RemoveMember { peer_id: pb } } }.encode();
    let kind_at = 2 + 8 + 16 + 16;
    rot[kind_at] = 0x07;
    assert_eq!(AccountSync::decode(&rot), None);
    rot[kind_at] = 0x00;
    assert_eq!(AccountSync::decode(&rot), None);
    // A payload that does not belong to its kind.
    let mut wrong = AccountSync { stamp_millis: 5, change: AccountChange::GroupOpRequest { group_id: GID, request_id: [3; 16], kind: GroupOpKind::RemoveMember { peer_id: pb } } }.encode();
    wrong[kind_at] = 0x04;
    assert_eq!(AccountSync::decode(&wrong), None);
}
