//! Who wins when two group operations are signed for the same place in the history (PROTOCOL 13.3). The rank is the tier of
//! the author (admin before member), his seniority, the class of the operation and only then the digest, which the sender
//! can grind by signing again. These tests pin the rule itself (the pure functions on fixed rows) and every pairing of
//! concurrent operations in every order of arrival, with the digest ground to be lower and higher than the rival's.

use std::sync::atomic::{AtomicU64, Ordering};

use libsignal_protocol::IdentityKeyPair;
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
const REJECTED_AUTH: ApplyOutcome = ApplyOutcome::RejectedAuthorization;

fn pid(n: u8) -> PeerId {
    let mut p = [n; 33];
    p[0] = 0x05;
    p
}

fn row(peer: PeerId, role: GroupRole, joined: u64, by_self: bool, by: PeerId) -> GroupMember {
    GroupMember {
        peer_id: peer,
        display_name: String::new(),
        role,
        joined_at_epoch: joined,
        status: MemberStatus::Active,
        added_by: Some(if by_self { peer } else { by }),
    }
}

/// The rows of the design: A founder, B and C created with him (B admin), D admin who joined at epoch 2, X member at 4.
fn rows_g2() -> Vec<GroupMember> {
    let (a, b, c, d, x) = (pid(1), pid(2), pid(3), pid(4), pid(5));
    vec![
        row(a, GroupRole::Admin, 0, true, a),
        row(b, GroupRole::Admin, 0, false, a),
        row(c, GroupRole::Member, 0, false, a),
        row(d, GroupRole::Admin, 2, false, a),
        row(x, GroupRole::Member, 4, false, a),
    ]
}

fn remove(p: PeerId) -> GroupOpKind {
    GroupOpKind::RemoveMember { peer_id: p }
}
fn demote(p: PeerId) -> GroupOpKind {
    GroupOpKind::DemoteAdmin { peer_id: p }
}
fn promote(p: PeerId) -> GroupOpKind {
    GroupOpKind::PromoteAdmin { peer_id: p }
}
fn rename_kind(name: &str) -> GroupOpKind {
    GroupOpKind::Rename { new_name: name.into() }
}
fn rotate(n: u8) -> GroupOpKind {
    GroupOpKind::RotateSenderKey { new_distribution_id: [n; 16] }
}

#[test]
fn seniority_orders_by_epoch_then_the_founder_then_the_peer_id() {
    let rows = rows_g2();
    let (a, b, c, d, x) = (pid(1), pid(2), pid(3), pid(4), pid(5));
    assert_eq!(seniority(&rows, &a), Some((0, 0, a)));
    assert_eq!(seniority(&rows, &b), Some((0, 1, b)));
    assert_eq!(seniority(&rows, &c), Some((0, 1, c)));
    assert_eq!(seniority(&rows, &d), Some((2, 1, d)));
    assert_eq!(seniority(&rows, &x), Some((4, 1, x)));
    let order = [a, b, c, d, x].map(|p| seniority(&rows, &p).unwrap());
    assert!(order.windows(2).all(|w| w[0] < w[1]));
    // A row without `added_by` counts as not founded by himself.
    let mut open = rows.clone();
    open[0].added_by = None;
    assert_eq!(seniority(&open, &a), Some((0, 1, a)));
    // Removed and unknown peers have none; a pending member does.
    let mut gone = rows.clone();
    gone[2].status = MemberStatus::Removed;
    gone[3].status = MemberStatus::PendingSkdm;
    assert_eq!(seniority(&gone, &c), None);
    assert_eq!(seniority(&gone, &pid(9)), None);
    assert_eq!(seniority(&gone, &d), Some((2, 1, d)));
    assert!(is_admin(&gone, &d) && !is_admin(&gone, &c) && !is_admin(&gone, &pid(9)));
}

#[test]
fn authorised_in_applies_the_hierarchy_to_removing_demoting_and_promoting() {
    let rows = rows_g2();
    let (a, b, c, d, x) = (pid(1), pid(2), pid(3), pid(4), pid(5));
    let yes = |op: PeerId, k: GroupOpKind| assert!(authorised_in(&rows, &op, &k), "{op:?} must be allowed");
    let no = |op: PeerId, k: GroupOpKind| assert!(!authorised_in(&rows, &op, &k), "{op:?} must be refused");
    for k in [remove(b), remove(d), demote(d), remove(c)] {
        yes(a, k);
    }
    for k in [remove(a), demote(a)] {
        no(b, k);
    }
    for k in [remove(d), remove(c)] {
        yes(b, k);
    }
    for k in [remove(a), remove(b), demote(b)] {
        no(d, k);
    }
    for k in [remove(c), remove(d), demote(d)] {
        yes(d, k);
    }
    yes(a, promote(c));
    yes(a, promote(x));
    yes(b, promote(c));
    no(d, promote(c));
    yes(d, promote(x));
    yes(c, rotate(1));
    no(c, remove(d));
    no(c, rename_kind("n"));
    no(c, GroupOpKind::AddMember { peer_id: pid(9), role: GroupRole::Member, display_name: "N".into() });
    no(pid(9), rotate(1));
    no(a, GroupOpKind::Create { name: "n".into(), initial_members: vec![] });
    // A removed admin signs nothing.
    let mut gone = rows.clone();
    gone[1].status = MemberStatus::Removed;
    assert!(!authorised_in(&gone, &b, &rotate(1)));
    assert!(!authorised_in(&gone, &b, &rename_kind("n")));
}

#[test]
fn the_rank_compares_tier_then_seniority_then_class_then_digest() {
    let r = |tier, joined, flag, who: u8, class, d: u8| ForkRank { tier, seniority: (joined, flag, pid(who)), class, digest: [d; 32] };
    // Seniority before the digest, before the class, and the tier before the seniority.
    assert!(r(0, 0, 0, 1, 0, 0x22) < r(0, 0, 1, 2, 0, 0x11));
    assert!(r(0, 0, 1, 2, 1, 0xFF) < r(0, 2, 1, 4, 0, 0x00));
    assert!(r(1, 0, 0, 1, 0, 0x00) > r(0, 2, 1, 4, 1, 0xFF));
    // The same author: the class, then the digest last.
    assert!(r(0, 0, 1, 2, 0, 0xFF) < r(0, 0, 1, 2, 1, 0x00));
    assert!(r(0, 0, 1, 2, 0, 0x01) < r(0, 0, 1, 2, 0, 0x02));
    // Founding members other than the founder tie on the epoch and the flag: the peer id decides.
    assert!(r(0, 0, 1, 2, 1, 7) < r(0, 0, 1, 3, 1, 7));
    assert!(ForkRank::WORST > r(1, 50, 1, 9, 1, 0xFF));
}

// ───── concurrent operations ─────

/// A (founder), B (admin, created with A), C (member, created with A), D (admin, added by A at epoch 2), X (member, added at
/// epoch 3). `g1` is the group at epoch 1 (A, B, C), `g2` at epoch 3.
struct World {
    a: Id,
    b: Id,
    c: Id,
    d: Id,
    g1: ChatGroup,
    g2: ChatGroup,
}

fn world() -> World {
    let (a, b, c, d, x) = (Id::new(), Id::new(), Id::new(), Id::new(), Id::new());
    let (pa, pb, pc) = (a.identity_public(), b.identity_public(), c.identity_public());
    let create = GroupOp::sign(&a, GID, 0, ZERO_PARENT_DIGEST, pa, 1_000, member_set_root(&[]), create_kind(&pa, "team", &[(pb, "B".into()), (pc, "C".into())])).unwrap();
    let mut g = ChatGroup::create_from_create(&create, &create.encoded().unwrap(), f64::MAX).unwrap();
    g.pending_invitation = false;
    let p = at(&a, &g, promote(pb));
    assert_eq!(g.apply(&p), ApplyOutcome::Applied { epoch: 1 });
    let g1 = g.clone();
    let add_d = at(&a, &g, GroupOpKind::AddMember { peer_id: d.identity_public(), role: GroupRole::Admin, display_name: "D".into() });
    assert_eq!(g.apply(&add_d), ApplyOutcome::Applied { epoch: 2 });
    let add_x = at(&a, &g, GroupOpKind::AddMember { peer_id: x.identity_public(), role: GroupRole::Member, display_name: "X".into() });
    assert_eq!(g.apply(&add_x), ApplyOutcome::Applied { epoch: 3 });
    World { a, b, c, d, g1, g2: g }
}

/// A fresh signature of `kind` by `who` for the epoch after `g`, on its head. The timestamp differs on every call, so every
/// call is a new op with a new digest (what an attacker grinds).
fn at(who: &Id, g: &ChatGroup, kind: GroupOpKind) -> GroupOp {
    static CLOCK: AtomicU64 = AtomicU64::new(5_000);
    GroupOp::sign(who, g.id, g.current_epoch + 1, g.last_op_digest, who.identity_public(), CLOCK.fetch_add(1, Ordering::Relaxed), g.member_set_root(), kind).unwrap()
}

fn digest(op: &GroupOp) -> Digest {
    op.digest().unwrap()
}

/// An op whose digest is not near either end of the range, so that a rival can be ground below and above it in a few tries.
fn mid(make: &dyn Fn() -> GroupOp) -> GroupOp {
    (0..400).map(|_| make()).find(|op| (0x40..0xC0).contains(&digest(op)[0])).expect("a digest in the middle within 400 signatures")
}

/// Sign again until the digest is lower (or higher) than `than`.
fn ground(make: &dyn Fn() -> GroupOp, than: &GroupOp, lower: bool) -> GroupOp {
    for _ in 0..400 {
        let op = make();
        if (digest(&op) < digest(than)) == lower {
            return op;
        }
    }
    panic!("no digest on the wanted side in 400 signatures");
}

fn run(g0: &ChatGroup, ops: &[&GroupOp]) -> (ChatGroup, Vec<(ApplyOutcome, ApplySideEffects)>) {
    let mut g = g0.clone();
    let outs = ops
        .iter()
        .map(|op| {
            let mut sx = ApplySideEffects::default();
            let out = g.apply_with(op, &mut sx);
            (out, sx)
        })
        .collect();
    (g, outs)
}

fn perms(n: usize) -> Vec<Vec<usize>> {
    if n == 1 {
        return vec![vec![0]];
    }
    let mut all = Vec::new();
    for rest in perms(n - 1) {
        for at in 0..n {
            let mut p = rest.clone();
            p.insert(at, n - 1);
            all.push(p);
        }
    }
    all
}

fn status(g: &ChatGroup, p: &Id) -> Option<MemberStatus> {
    g.members.iter().find(|m| m.peer_id == p.identity_public()).map(|m| m.status)
}

/// A descendant of a digest that lost a contested epoch is dropped as a lost fork; of one that was only refused it is an
/// equivocation. Tells the two apart without looking inside the group.
fn is_remembered_as_lost(g: &ChatGroup, signer: &Id, refused: &GroupOp) -> bool {
    let mut g = g.clone();
    let child = GroupOp::sign(signer, g.id, g.current_epoch + 1, digest(refused), signer.identity_public(), 6_000, g.member_set_root(), rename_kind("child")).unwrap();
    match g.apply(&child) {
        ApplyOutcome::RejectedLostFork { .. } => true,
        ApplyOutcome::RejectedEquivocation { .. } => false,
        other => panic!("unexpected {other:?}"),
    }
}

/// Both orders of two ops against a state, with the second op's digest ground below and above the first's. `check` sees
/// the group, the outcomes and the order.
fn both_orders(g0: &ChatGroup, x: &dyn Fn() -> GroupOp, y: &dyn Fn() -> GroupOp, check: &dyn Fn(&ChatGroup, &[(ApplyOutcome, ApplySideEffects)], bool, &GroupOp, &GroupOp)) {
    let x = mid(x);
    for lower in [true, false] {
        let y = ground(y, &x, lower);
        let (g, outs) = run(g0, &[&x, &y]);
        check(&g, &outs, true, &x, &y);
        let (g, outs) = run(g0, &[&y, &x]);
        check(&g, &outs, false, &x, &y);
    }
}

#[test]
fn f1_a_removed_admin_cannot_remove_the_admin_who_removed_him() {
    let w = world();
    let (pa, pb) = (w.a.identity_public(), w.b.identity_public());
    for _ in 0..8 {
        both_orders(&w.g1, &|| at(&w.a, &w.g1, remove(pb)), &|| at(&w.b, &w.g1, remove(pa)), &|g, outs, x_first, x, y| {
            let (xi, yi) = if x_first { (0, 1) } else { (1, 0) };
            assert_eq!(outs[yi].0, REJECTED_AUTH);
            assert_eq!(outs[xi].0, ApplyOutcome::Applied { epoch: 2 });
            assert_eq!(outs[xi].1.reorg_epoch, None);
            assert_eq!((g.current_epoch, g.last_op_digest, g.display_name.as_str()), (2, digest(x), "team"));
            assert_eq!(status(g, &w.b), Some(MemberStatus::Removed));
            assert_eq!(g.role_of(&pa), Some(GroupRole::Admin));
            assert!(!is_remembered_as_lost(g, &w.a, y), "a refused op is no lost fork");
        });
    }
}

#[test]
fn f1_a_demotion_cannot_be_answered_with_a_removal_or_a_demotion() {
    let w = world();
    let (pa, pb) = (w.a.identity_public(), w.b.identity_public());
    for answer in [remove(pa), demote(pa)] {
        both_orders(&w.g1, &|| at(&w.a, &w.g1, demote(pb)), &|| at(&w.b, &w.g1, answer.clone()), &|g, outs, x_first, x, _| {
            assert_eq!(outs[if x_first { 1 } else { 0 }].0, REJECTED_AUTH);
            assert_eq!(g.last_op_digest, digest(x));
            assert_eq!(g.role_of(&pb), Some(GroupRole::Member));
            assert_eq!(g.role_of(&pa), Some(GroupRole::Admin));
        });
    }
}

#[test]
fn f2_the_removal_beats_a_rename_of_the_removed_admin_in_both_orders() {
    let w = world();
    let pb = w.b.identity_public();
    both_orders(&w.g1, &|| at(&w.a, &w.g1, remove(pb)), &|| at(&w.b, &w.g1, rename_kind("b stays")), &|g, outs, x_first, x, y| {
        if x_first {
            assert_eq!(outs[1].0, ApplyOutcome::RejectedLostFork { epoch: 2 });
            assert!(is_remembered_as_lost(g, &w.a, y));
        } else {
            assert_eq!(outs[1].0, ApplyOutcome::Applied { epoch: 2 });
            assert_eq!(outs[1].1.reorg_epoch, Some(2));
            assert_eq!(outs[1].1.undone_ops, vec![y.encoded().unwrap()]);
        }
        assert_eq!((g.display_name.as_str(), g.last_op_digest), ("team", digest(x)));
        assert_eq!(status(g, &w.b), Some(MemberStatus::Removed));
    });
}

#[test]
fn f3_a_member_cannot_take_back_an_admin_operation_with_a_rotation() {
    let w = world();
    both_orders(&w.g1, &|| at(&w.a, &w.g1, rename_kind("new")), &|| at(&w.c, &w.g1, rotate(5)), &|g, outs, x_first, x, _| {
        if x_first {
            assert_eq!(outs[1].0, ApplyOutcome::RejectedLostFork { epoch: 2 });
        } else {
            assert_eq!(outs[1].1.reorg_epoch, Some(2));
        }
        assert_eq!((g.display_name.as_str(), g.last_op_digest), ("new", digest(x)));
    });
    // The same against the kinds the audit named: a promotion and an addition.
    let pc = w.c.identity_public();
    both_orders(&w.g1, &|| at(&w.a, &w.g1, promote(pc)), &|| at(&w.c, &w.g1, rotate(6)), &|g, _, _, x, _| {
        assert_eq!(g.last_op_digest, digest(x));
        assert_eq!(g.role_of(&pc), Some(GroupRole::Admin));
    });
}

#[test]
fn f4_to_f5_the_older_admin_wins_whatever_the_digest_says() {
    let w = world();
    // Founder against his first admin, and B against the admin who came later.
    both_orders(&w.g1, &|| at(&w.a, &w.g1, rename_kind("a")), &|| at(&w.b, &w.g1, rename_kind("b")), &|g, _, _, x, _| {
        assert_eq!((g.display_name.as_str(), g.last_op_digest), ("a", digest(x)));
    });
    both_orders(&w.g2, &|| at(&w.b, &w.g2, rename_kind("b")), &|| at(&w.d, &w.g2, rename_kind("d")), &|g, _, _, x, _| {
        assert_eq!((g.display_name.as_str(), g.last_op_digest, g.current_epoch), ("b", digest(x), 4));
    });
}

#[test]
fn f6_f19_a_younger_admin_cannot_remove_or_demote_an_older_one_even_alone() {
    let w = world();
    let (pa, pb) = (w.a.identity_public(), w.b.identity_public());
    for k in [remove(pa), demote(pa)] {
        let op = at(&w.b, &w.g1, k);
        let (g, outs) = run(&w.g1, &[&op]);
        assert_eq!(outs[0].0, REJECTED_AUTH);
        assert_eq!((g.current_epoch, g.last_op_digest), (1, w.g1.last_op_digest));
    }
    for k in [remove(pb), demote(pb)] {
        let op = at(&w.d, &w.g2, k);
        let (g, outs) = run(&w.g2, &[&op]);
        assert_eq!(outs[0].0, REJECTED_AUTH);
        assert_eq!(g.current_epoch, 3);
    }
}

#[test]
fn f7_only_an_older_admin_can_promote() {
    let w = world();
    let pc = w.c.identity_public();
    let by_d = at(&w.d, &w.g2, promote(pc));
    assert_eq!(run(&w.g2, &[&by_d]).1[0].0, REJECTED_AUTH);
    let by_a = at(&w.a, &w.g2, promote(pc));
    assert_eq!(run(&w.g2, &[&by_a]).1[0].0, ApplyOutcome::Applied { epoch: 4 });
}

#[test]
fn f8_three_admins_removing_each_other_end_on_one_chain_in_all_six_orders() {
    let w = world();
    let (pa, pb, pd) = (w.a.identity_public(), w.b.identity_public(), w.d.identity_public());
    let (x, y) = (at(&w.a, &w.g2, remove(pb)), at(&w.b, &w.g2, remove(pd)));
    let z = at(&w.d, &w.g2, remove(pa));
    let ops = [&x, &y, &z];
    for order in perms(3) {
        let seq: Vec<&GroupOp> = order.iter().map(|&i| ops[i]).collect();
        let (g, outs) = run(&w.g2, &seq);
        assert_eq!((g.current_epoch, g.last_op_digest), (4, digest(&x)), "order {order:?}");
        assert_eq!(status(&g, &w.b), Some(MemberStatus::Removed));
        assert_eq!(g.role_of(&pa), Some(GroupRole::Admin));
        assert_ne!(status(&g, &w.d), Some(MemberStatus::Removed), "order {order:?}");
        let z_at = order.iter().position(|&i| i == 2).unwrap();
        assert_eq!(outs[z_at].0, REJECTED_AUTH);
    }
}

#[test]
fn f9_three_renames_by_admins_of_different_age_end_on_the_oldest_in_all_six_orders() {
    let w = world();
    let (ra, rb, rd) = (at(&w.a, &w.g2, rename_kind("a")), at(&w.b, &w.g2, rename_kind("b")), at(&w.d, &w.g2, rename_kind("d")));
    let ops = [&ra, &rb, &rd];
    for order in perms(3) {
        let seq: Vec<&GroupOp> = order.iter().map(|&i| ops[i]).collect();
        let (g, _) = run(&w.g2, &seq);
        assert_eq!((g.display_name.as_str(), g.last_op_digest, g.current_epoch), ("a", digest(&ra), 4), "order {order:?}");
    }
}

#[test]
fn f10_the_state_to_go_back_to_reaches_eight_operations() {
    let w = world();
    let mut at_b = w.g1.clone();
    let mut chain = Vec::new();
    for i in 0..9 {
        let op = at(&w.b, &at_b, rename_kind(&format!("b{i}")));
        assert!(matches!(at_b.apply(&op), ApplyOutcome::Applied { .. }));
        chain.push(op);
    }
    // Eight renames at epochs 2 to 9: the founder's rename at epoch 2 takes them all back.
    let mut g = w.g1.clone();
    for op in &chain[..8] {
        assert!(matches!(g.apply(op), ApplyOutcome::Applied { .. }));
    }
    let a2 = at(&w.a, &w.g1, rename_kind("a"));
    let mut sx = ApplySideEffects::default();
    assert_eq!(g.apply_with(&a2, &mut sx), ApplyOutcome::Applied { epoch: 2 });
    assert_eq!((sx.reorg_epoch, sx.undone_ops.len(), g.display_name.as_str()), (Some(2), 8, "a"));
    // Nine renames (epochs 2 to 10): epoch 2 is out of reach, so it stays an equivocation and the state does not change.
    let mut g = w.g1.clone();
    for op in &chain {
        assert!(matches!(g.apply(op), ApplyOutcome::Applied { .. }));
    }
    let mut sx = ApplySideEffects::default();
    assert_eq!(g.apply_with(&a2, &mut sx), ApplyOutcome::RejectedEquivocation { epoch: 2 });
    assert_eq!((sx.equivocation_epoch, g.current_epoch, g.last_op_digest), (Some(2), 10, digest(&chain[8])));
}

#[test]
fn f11_an_op_of_somebody_removed_before_its_epoch_is_refused_and_not_remembered() {
    let w = world();
    let pb = w.b.identity_public();
    let removal = at(&w.a, &w.g1, remove(pb));
    let mut after = w.g1.clone();
    assert_eq!(after.apply(&removal), ApplyOutcome::Applied { epoch: 2 });
    let c3 = mid(&|| at(&w.a, &after, rename_kind("c")));
    let b3 = ground(&|| at(&w.b, &after, rename_kind("b")), &c3, true);
    for order in [[&c3, &b3], [&b3, &c3]] {
        let (g, outs) = run(&after, &order);
        let b_at = order.iter().position(|o| std::ptr::eq(*o, &b3)).unwrap();
        assert_eq!(outs[b_at].0, REJECTED_AUTH);
        assert_eq!((g.display_name.as_str(), g.current_epoch, g.last_op_digest), ("c", 3, digest(&c3)));
        assert!(!is_remembered_as_lost(&g, &w.a, &b3));
    }
}

#[test]
fn f12_f14_a_removal_beats_any_other_op_of_its_author_whatever_the_digests() {
    let w = world();
    let pc = w.c.identity_public();
    both_orders(&w.g1, &|| at(&w.a, &w.g1, remove(pc)), &|| at(&w.a, &w.g1, rename_kind("x")), &|g, _, _, x, _| {
        assert_eq!((g.last_op_digest, g.display_name.as_str()), (digest(x), "team"));
        assert_eq!(status(g, &w.c), Some(MemberStatus::Removed));
    });
}

#[test]
fn f13_two_rotations_end_on_the_admin_who_signed_first_in_rank() {
    let w = world();
    both_orders(&w.g1, &|| at(&w.b, &w.g1, rotate(1)), &|| at(&w.c, &w.g1, rotate(2)), &|g, _, _, x, _| {
        assert_eq!(g.last_op_digest, digest(x));
    });
}

#[test]
fn f15_the_older_admin_removing_a_younger_one_beats_what_the_younger_one_signs() {
    let w = world();
    let pd = w.d.identity_public();
    both_orders(&w.g2, &|| at(&w.a, &w.g2, remove(pd)), &|| at(&w.d, &w.g2, rename_kind("d")), &|g, _, _, x, _| {
        assert_eq!((g.current_epoch, g.last_op_digest, g.display_name.as_str()), (4, digest(x), "team"));
        assert_eq!(status(g, &w.d), Some(MemberStatus::Removed));
    });
}

#[test]
fn f16_a_removed_admin_can_only_race_back_to_an_older_epoch_and_the_reissue_ends_it() {
    let w = world();
    let (pb, pd) = (w.b.identity_public(), w.d.identity_public());
    let _ = pd;
    let d4 = at(&w.d, &w.g2, rename_kind("d"));
    let mut after_d4 = w.g2.clone();
    assert_eq!(after_d4.apply(&d4), ApplyOutcome::Applied { epoch: 4 });
    let a5 = at(&w.a, &after_d4, remove(pb));
    let n = at(&w.b, &w.g2, rename_kind("b"));
    let mut at_n = w.g2.clone();
    assert_eq!(at_n.apply(&n), ApplyOutcome::Applied { epoch: 4 });
    let reissue = at(&w.a, &at_n, remove(pb));
    for order in [[&d4, &a5, &n, &reissue], [&d4, &n, &a5, &reissue]] {
        let (g, _) = run(&w.g2, &order);
        assert_eq!((g.current_epoch, g.last_op_digest, g.display_name.as_str()), (5, digest(&reissue), "b"));
        assert_eq!(status(&g, &w.b), Some(MemberStatus::Removed));
    }
    // Without the reissue the member who saw the race keeps B as admin: the rest the protocol text names.
    let (g, _) = run(&w.g2, &[&d4, &a5, &n]);
    assert_eq!((g.current_epoch, g.last_op_digest), (4, digest(&n)));
    assert_eq!(g.role_of(&pb), Some(GroupRole::Admin));
}

#[test]
fn f17_leaving_and_stepping_down_stay_allowed() {
    let w = world();
    let pd = w.d.identity_public();
    for k in [remove(pd), demote(pd)] {
        let op = at(&w.d, &w.g2, k);
        assert_eq!(run(&w.g2, &[&op]).1[0].0, ApplyOutcome::Applied { epoch: 4 });
    }
}

#[test]
fn f18_a_member_signing_an_admin_op_is_refused_not_remembered() {
    let w = world();
    let a2 = mid(&|| at(&w.a, &w.g1, rename_kind("a")));
    let z = ground(&|| at(&w.c, &w.g1, rename_kind("z")), &a2, true);
    for order in [[&a2, &z], [&z, &a2]] {
        let (g, outs) = run(&w.g1, &order);
        let z_at = order.iter().position(|o| std::ptr::eq(*o, &z)).unwrap();
        assert_eq!(outs[z_at].0, REJECTED_AUTH);
        assert_eq!((g.display_name.as_str(), g.last_op_digest), ("a", digest(&a2)));
        assert!(!is_remembered_as_lost(&g, &w.a, &z));
    }
}

/// The attack of the audit: the removed admin answers with a removal of his own, ground to a lower digest. Over many groups
/// the removed admin is still removed and the other admin is still admin, in both orders of arrival.
#[test]
fn a_removed_admin_never_gets_his_place_back() {
    let mut turned = 0;
    for _ in 0..8 {
        let w = world();
        let (pa, pb) = (w.a.identity_public(), w.b.identity_public());
        let x = mid(&|| at(&w.a, &w.g1, remove(pb)));
        for answer in [remove(pa), demote(pa)] {
            let y = ground(&|| at(&w.b, &w.g1, answer.clone()), &x, true);
            for order in [[&x, &y], [&y, &x]] {
                let (g, _) = run(&w.g1, &order);
                if status(&g, &w.b) != Some(MemberStatus::Removed) || g.role_of(&pa) != Some(GroupRole::Admin) {
                    turned += 1;
                }
            }
        }
    }
    assert_eq!(turned, 0);
}

/// The guards that run before an op is signed (`can_act_on_member`) agree with the apply gate: a younger admin is refused
/// removing or demoting an older one and promoting an older member, everything the gate allows passes the guard.
#[test]
fn the_guards_refuse_before_signing_what_the_gate_would_drop() {
    let w = world();
    let g = &w.g2;
    let (pa, pb, pc, pd) = (w.a.identity_public(), w.b.identity_public(), w.c.identity_public(), w.d.identity_public());
    let px = g.members.iter().find(|m| m.display_name == "X").unwrap().peer_id;
    use MemberAction::*;
    // The younger admin D against the founder A and the older admin B.
    for target in [pa, pb] {
        assert_eq!(can_act_on_member(g, &pd, &target, Remove), Err(ActionRefusal::TargetOutranksYou));
        assert_eq!(can_act_on_member(g, &pd, &target, Demote), Err(ActionRefusal::TargetOutranksYou));
    }
    // Promoting somebody who joined earlier than the promoter: C was created with the group, D joined at epoch 2.
    assert_eq!(can_act_on_member(g, &pd, &pc, Promote), Err(ActionRefusal::CannotPromoteOlder));
    assert_eq!(can_act_on_member(g, &pd, &px, Promote), Ok(()));
    // Older against younger, and any admin against a member without the admin role.
    for action in [Remove, Demote] {
        assert_eq!(can_act_on_member(g, &pa, &pd, action), Ok(()));
        assert_eq!(can_act_on_member(g, &pa, &pb, action), Ok(()));
    }
    assert_eq!(can_act_on_member(g, &pd, &pc, Remove), Ok(()));
    assert_eq!(can_act_on_member(g, &pd, &px, Remove), Ok(()));
    // Stepping down and leaving stay possible, including for the founder and the youngest admin.
    for who in [pa, pb, pd] {
        for action in [Remove, Demote] {
            assert_eq!(can_act_on_member(g, &who, &who, action), Ok(()));
        }
    }
    // The checks before the rank: a member is no admin, an absent target is absent.
    assert_eq!(can_act_on_member(g, &pc, &px, Remove), Err(ActionRefusal::NotAdmin));
    assert_eq!(can_act_on_member(g, &pa, &pid(99), Remove), Err(ActionRefusal::TargetNotInGroup));
    // B was created with the group but the founder is older still.
    for action in [Remove, Demote] {
        assert_eq!(can_act_on_member(g, &pb, &pa, action), Err(ActionRefusal::TargetOutranksYou));
    }
    // The guard and the gate say the same for every pair and action.
    let everyone = [pa, pb, pc, pd, px];
    for local in everyone {
        for target in everyone {
            for (action, kind) in [(Remove, remove(target)), (Demote, demote(target)), (Promote, promote(target))] {
                let guard = can_act_on_member(g, &local, &target, action);
                let admin = is_admin(&g.members, &local);
                assert_eq!(guard.is_ok(), admin && authorised_in(&g.members, &local, &kind), "{local:?} {action:?} {target:?}");
            }
        }
    }
}
