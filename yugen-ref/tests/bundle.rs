//! Property tests of specification 0.3: the bundle (§15), fees and weight
//! (§16), and the 0.3 safety-rule changes (§13.2.1, §13.2.2, §13.3). Each
//! test that models an interaction of two rules names both.

use proptest::prelude::*;
use std::collections::BTreeSet;
use std::sync::OnceLock;
use yugen_ref::bundle::*;
use yugen_ref::hash::B32;
use yugen_ref::params::*;
use yugen_ref::safety::*;
use yugen_ref::statement::precheck;
use yugen_ref::transfer::{FLAG_LEAFFEE, FLAG_MASK};
use yugen_ref::vectors::b32;
use yugen_ref::vectors_bundle::{make, H_BLOCK};

fn cfg(cases: u32) -> ProptestConfig {
    ProptestConfig { cases, failure_persistence: None, ..ProptestConfig::default() }
}

fn sample() -> &'static (Bundle, B32) {
    static S: OnceLock<(Bundle, B32)> = OnceLock::new();
    S.get_or_init(|| {
        let host = |count, _share: u16, b: u8| Node::sub(count, [&[0x76u8, 0xa9, 0x14][..], &[b; 20], &[0x88, 0xac]].concat());
        let tree = Node::merge(vec![Node::merge(vec![host(2, 500, 1), host(1, 10, 2)]), host(2, 1, 3)]);
        // A withdrawal, a deposit with change, a transfer with a package, two plain ones.
        let (b, _) = make(&[(0, 4), (1, 3), (1, 1), (2, 0), (3, 8)], tree);
        let (_, stmt) = bundle_views(&b, BRANCH_ID, NET_MAIN, H_BLOCK, 0).unwrap();
        (b, stmt)
    })
}

// ---- generators for the rule model

const G: u64 = 1_000_000_000;

fn nf(i: u8) -> B32 {
    b32("prop-nf", i as u32)
}
fn op(i: u8) -> Outpoint {
    Outpoint { txid: b32("prop-utxo", i as u32), index: i as u32 }
}

fn arb_transfer() -> impl Strategy<Value = TView> {
    (0u8..10, 1u8..10, 0u8..4, 0u8..3, 1u64..40, prop::collection::vec(0u8..6, 1..3), 0u64..3, any::<bool>()).prop_map(|(a, d, class, kind, amt, ins, change, sig)| {
        let mut t = TView { nf: [nf(a), nf((a + d) % 10)], fee: BASE_FEE << class, class_fee: BASE_FEE << class, vb_in: 0, vb_out: 0, vin: vec![], vout: vec![] };
        match kind {
            1 => {
                t.vb_out = amt * G;
                t.vout = if amt % 2 == 0 { vec![amt * G / 2, amt * G / 2] } else { vec![amt * G] };
            }
            2 => {
                let ins: BTreeSet<u8> = ins.into_iter().collect();
                // Utxo `i` holds `(i + 1) * 10 YEC`; the deposit takes all of it but the change.
                let total: u64 = ins.iter().map(|&i| (i as u64 + 1) * 10 * G).sum();
                t.vin = ins.iter().map(|&i| InView { prevout: op(i), sig_ok: sig || i != 0 }).collect();
                t.vout = (0..change).map(|_| G).collect();
                t.vb_in = total - change * G;
            }
            _ => {}
        }
        t
    })
}

fn arb_pool() -> impl Strategy<Value = Pool> {
    (prop::collection::btree_set(0u8..10, 0..4), prop::collection::vec(0u8..3, 6), 0u64..2_000, 0u64..130, 0u64..35).prop_map(|(spent, utx, bal, gross, imm)| {
        let mut p = Pool { balance: bal * G, commitments: 7, gross: gross * G, immediate: imm.min(gross) * G, ..Pool::default() };
        p.nullifiers = spent.into_iter().map(nf).collect();
        for (i, state) in utx.into_iter().enumerate() {
            // 0: absent, 1: spendable, 2: not yet spendable.
            if state > 0 {
                p.utxos.insert(op(i as u8), Utxo { value: (i as u64 + 1) * 10 * G, spendable_from: if state == 1 { 0 } else { 9_999 } });
            }
        }
        p
    })
}

fn env() -> Env {
    Env { h: 5_000, cap: 1_500 * G, k: 125 * G, ks: 31 * G, maturity: EXIT_MATURITY }
}

/// Sub-bundles of at most 4 under merges; a record is claimed when its flag is set (0.5.0).
fn tree_for(n: usize, cut: usize, s1: u16, s2: u16) -> Node {
    let rec = |on: bool, b: u8| if on { [&[0x76u8, 0xa9, 0x14][..], &[b; 20], &[0x88, 0xac]].concat() } else { vec![] };
    let subs = |k: usize, on: bool, b: u8| -> Vec<Node> {
        let mut v = Vec::new();
        let mut left = k;
        while left > 0 { let c = left.min(4); v.push(Node::sub(c as u8, rec(on, b))); left -= c; }
        v
    };
    let cut = cut % n;
    let mut all = if cut == 0 { subs(n, s1 % 2 == 1, 1) } else { [subs(cut, s1 % 2 == 1, 1), subs(n - cut, s2 % 2 == 1, 2)].concat() };
    if all.len() == 1 { return all.pop().unwrap(); }
    Node::merge_with(all, rec(s2 % 3 == 0, 3))
}

fn one_sub(n: usize) -> Node {
    tree_for(n, 0, 0, 1)
}

fn total_utxo(p: &Pool) -> u128 {
    p.utxos.values().map(|u| u.value as u128).sum()
}

/// What a pool holds apart from the identity of its outputs.
fn shape(p: &Pool) -> (BTreeSet<B32>, u64, u64, u64, u64, u128, usize, Vec<u64>) {
    (p.nullifiers.clone(), p.commitments, p.balance, p.gross, p.immediate, total_utxo(p), p.utxos.len(), p.queue.iter().map(|q| q.2).collect())
}

proptest! {
    #![proptest_config(cfg(400))]

    /// Skip rule x value balance x host fees x undo data (T-2, T-3, SPEC-74 to SPEC-80).
    #[test]
    fn connecting_a_bundle(pool in arb_pool(), ts in prop::collection::vec(arb_transfer(), 1..7), cut in 0usize..6, s1 in 0u16..=500, s2 in 0u16..=500) {
        let e = env();
        let view = BView { txid: b32("prop-bundle", 1), tree: tree_for(ts.len(), cut, s1, s2), transfers: ts.clone() };
        let mut p = pool.clone();
        match connect_bundle(&mut p, &e, &view) {
            Err(_) => prop_assert_eq!(&p, &pool, "an invalid bundle changes nothing"),
            Ok(c) => {
                // Value: what left the pool and the transparent side is exactly the fees.
                prop_assert_eq!(total_utxo(&p) + p.balance as u128 + c.fees as u128, total_utxo(&pool) + pool.balance as u128);
                // Provers' pay (0.5.0): POT is 600 permille of the fees; each record
                // floor(POT u / U); never more than POT; the residue below the record count.
                prop_assert_eq!(c.pay.pot, c.fees * PROVER_PERMILLE / 1000);
                let paid: u64 = c.pay.records.iter().map(|r| r.pay).sum();
                prop_assert!(paid <= c.pay.pot && c.pay.owed() <= paid);
                for r in &c.pay.records {
                    let want = if c.pay.u_total == 0 { 0 } else { (c.pay.pot as u128 * r.u / c.pay.u_total) as u64 };
                    prop_assert_eq!(r.pay, want);
                }
                if c.pay.u_total > 0 { prop_assert!(c.pay.pot - paid < c.pay.records.len() as u64); }
                prop_assert_eq!(c.fees, c.undo.applied.iter().map(|&i| ts[i].fee).sum::<u64>());
                prop_assert!(!c.undo.applied.is_empty());
                let mut out_index = 0u32;
                for (i, t) in ts.iter().enumerate() {
                    let outs: Vec<Outpoint> = (0..t.vout.len() as u32).map(|j| Outpoint { txid: view.txid, index: out_index + j }).collect();
                    out_index += t.vout.len() as u32;
                    if matches!(c.verdicts[i], Verdict::Applied(_)) {
                        prop_assert!(t.nf.iter().all(|x| p.nullifiers.contains(x)));
                        prop_assert!(t.vin.iter().all(|x| !p.utxos.contains_key(&x.prevout)));
                        prop_assert!(outs.iter().all(|o| p.utxos.contains_key(o)));
                    } else {
                        // A skipped transfer adds nothing: no output, and no input of its own is spent
                        // (an input may still be gone because an applied transfer spent it).
                        prop_assert!(outs.iter().all(|o| !p.utxos.contains_key(o)));
                        for x in &t.vin {
                            let by_other = ts.iter().enumerate().any(|(k, o)| k != i && matches!(c.verdicts[k], Verdict::Applied(_)) && o.vin.iter().any(|y| y.prevout == x.prevout));
                            prop_assert!(by_other || p.utxos.get(&x.prevout) == pool.utxos.get(&x.prevout));
                        }
                    }
                }
                // Nullifiers added are exactly those of applied transfers.
                let added: BTreeSet<B32> = p.nullifiers.difference(&pool.nullifiers).cloned().collect();
                prop_assert_eq!(&added, &c.undo.nullifiers.iter().cloned().collect::<BTreeSet<_>>());
                prop_assert_eq!(p.commitments, pool.commitments + 2 * c.undo.applied.len() as u64);
                // Skip rule x ratchet (S3): a bundle never takes a pool under the cap over it.
                prop_assert!(pool.balance > e.cap || p.balance <= e.cap);
                // Skip rule x outflow: the window's totals stay within K and Ks.
                prop_assert!(pool.gross > e.k || p.gross <= e.k);
                prop_assert!(pool.immediate > e.ks || p.immediate <= e.ks);
                // Undo (T-2): disconnect restores the pool, and no nullifier of an earlier block is removed.
                let mut q = p.clone();
                disconnect_bundle(&mut q, &c.undo);
                prop_assert_eq!(&q, &pool);
            }
        }
    }

    /// A bundle is its transfers in order: connecting them one bundle each gives the same pool
    /// (skip rule x zero-applied rule: a transfer that would be skipped is a bundle that is invalid).
    #[test]
    fn a_bundle_is_its_transfers_in_order(pool in arb_pool(), ts in prop::collection::vec(arb_transfer(), 1..7)) {
        let e = env();
        let view = BView { txid: b32("prop-bundle", 2), tree: one_sub(ts.len()), transfers: ts.clone() };
        let mut whole = pool.clone();
        if let Ok(c) = connect_bundle(&mut whole, &e, &view) {
            let mut single = pool.clone();
            for (i, t) in ts.iter().enumerate() {
                let r = connect_bundle(&mut single, &e, &BView { txid: b32("prop-single", i as u32), tree: one_sub(1), transfers: vec![t.clone()] });
                prop_assert_eq!(r.is_ok(), matches!(c.verdicts[i], Verdict::Applied(_)));
                if let Ok(s) = r {
                    prop_assert_eq!(Verdict::Applied(match c.verdicts[i] { Verdict::Applied(x) => x, _ => None }), s.verdicts[0]);
                }
            }
            prop_assert_eq!(shape(&whole), shape(&single));
        }
    }

    /// Merging (0.5.0, SPEC-202): a merge of two bundles applies what the two apply side
    /// by side; its pot is 600 permille of their fees together, paid by work, never more.
    #[test]
    fn merging_pays_the_pot_by_work(pool in arb_pool(), a in prop::collection::vec(arb_transfer(), 1..5), b in prop::collection::vec(arb_transfer(), 1..5), sa in 0u16..=500, sb in 0u16..=500) {
        let e = env();
        let (va, vb) = (BView { txid: b32("prop-bundle", 3), tree: tree_for(a.len(), 0, sa, 1), transfers: a.clone() }, BView { txid: b32("prop-bundle", 4), tree: tree_for(b.len(), 0, sb, 1), transfers: b.clone() });
        let mut side = pool.clone();
        let (Ok(ca), Ok(cb)) = (connect_bundle(&mut side, &e, &va), connect_bundle(&mut side, &e, &vb)) else { return Ok(()); };
        let merged = BView { txid: b32("prop-bundle", 5), tree: Node::merge_with(vec![va.tree.clone(), vb.tree.clone()], vec![0x76, 0xa9, 0x14, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 0x88, 0xac]), transfers: [a, b].concat() };
        let mut one = pool.clone();
        let cm = connect_bundle(&mut one, &e, &merged).unwrap();
        prop_assert_eq!(cm.pay.pot, (ca.fees + cb.fees) * PROVER_PERMILLE / 1000);
        prop_assert!(cm.pay.records.iter().map(|r| r.pay).sum::<u64>() <= cm.pay.pot);
        prop_assert_eq!(cm.pay.records.len(), 3 + ca.pay.records.len() + cb.pay.records.len());
        prop_assert_eq!(cm.fees, ca.fees + cb.fees);
        prop_assert_eq!(shape(&one), shape(&side));
    }

    /// Every byte of a bundle is bound: by the statement, or (inputs) by the deposit
    /// signatures, or (proof hashes) by the proofs themselves.
    #[test]
    fn every_bundle_byte_is_bound(at in any::<prop::sample::Index>(), bit in 0u8..8) {
        let (b, stmt) = sample();
        let mut enc = b.encode();
        let i = at.index(enc.len());
        enc[i] ^= 1 << bit;
        if let Ok(b2) = Bundle::decode(&enc) {
            if let Ok((_, stmt2)) = bundle_views(&b2, BRANCH_ID, NET_MAIN, H_BLOCK, 0) {
                if &stmt2 == stmt {
                    let mut same = b2.clone();
                    same.proof_hash = b.proof_hash;
                    for (r, o) in same.records.iter_mut().zip(&b.records) {
                        r.vin = o.vin.clone();
                    }
                    prop_assert_eq!(&same, b, "byte {} is bound by nothing", i);
                }
            }
        }
    }

    /// The deposit digest covers the transfer, the whole input list, the input's index, amount and script.
    #[test]
    fn deposit_digest_covers_its_inputs(th0 in any::<[u8; 32]>(), th1 in any::<[u8; 16]>(), n in 1usize..4, k in 0usize..4, amount in any::<u64>(), code in prop::collection::vec(any::<u8>(), 0..40), what in 0u8..8, byte in any::<prop::sample::Index>(), bit in 0u8..8) {
        let th: [u8; 48] = [&th0[..], &th1[..]].concat().try_into().unwrap();
        let prevouts: Vec<Outpoint> = (0..n as u8).map(op).collect();
        let k = (k % n) as u32;
        let d = deposit_sighash(BRANCH_ID, NET_MAIN, &th, &prevouts, k, amount, &code);
        let (mut th2, mut p2, mut k2, mut a2, mut c2, mut br, mut net) = (th, prevouts.clone(), k, amount, code.clone(), BRANCH_ID, NET_MAIN);
        match what {
            0 => th2[byte.index(48)] ^= 1 << bit,
            1 => { let j = byte.index(n); p2[j].txid[bit as usize] ^= 1; }
            2 => { let j = byte.index(n); p2[j].index ^= 1 << bit; }
            3 => { if n < 2 { return Ok(()); } k2 = (k + 1) % n as u32; }
            4 => a2 ^= 1 << (bit as u32 * 8),
            5 => c2.push(bit),
            6 => br ^= 1 << bit,
            _ => net ^= 1,
        }
        prop_assert_ne!(d, deposit_sighash(br, net, &th2, &p2, k2, a2, &c2));
    }

    /// The tree limits (SPEC-73; since 0.4.9 SPEC-201: sub-bundles of 1 to 4, merges of 1 to 4, at
    /// most five merge levels); different trees over the same leaves give different statements.
    #[test]
    fn tree_limits_and_shapes(counts in prop::collection::vec(1u8..=3, 1..5), split in 0usize..4, wrap in 0u8..5, lp in prop::collection::vec(any::<[u8; 32]>(), 15)) {
        let subs: Vec<Node> = counts.iter().map(|&c| Node::sub(c, vec![0xa9, 0x14, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 0x87])).collect();
        let n: usize = counts.iter().map(|&c| c as usize).sum();
        let flat = if subs.len() == 1 { subs[0].clone() } else { Node::merge(subs.clone()) };
        let s = split % subs.len();
        let nested = if s == 0 { Node::merge(vec![flat.clone()]) } else { Node::merge(vec![Node::merge(subs[..s].to_vec()), Node::merge(subs[s..].to_vec())]) };
        let mut deep = nested.clone();
        for _ in 0..wrap {
            deep = Node::merge(vec![deep]);
        }
        let stmts: Vec<B32> = [&flat, &nested].iter().map(|t| bundle_statement(t, &lp[..n], 0)).collect();
        prop_assert_ne!(stmts[0], stmts[1]);
        prop_assert_ne!(bundle_statement(&flat, &lp[..n], 0), bundle_statement(&flat, &lp[..n], 1));
        prop_assert!(nested.depth() <= 2 && flat.depth() <= 1 && deep.depth() <= 6);
        // Only the tree is decoded here: a bundle with these trees and no transfers is truncated
        // after the tree when the tree is within the limits, and refused for its depth otherwise.
        let enc = |t: &Node| Bundle { anchors: vec![AnchorEntry { slot: 1, anchor_root: [0; 48], reg_root: [0; 48], block_hash: [0; 32] }], tree: t.clone(), records: vec![], proof_hash: [[0; 32]; 2] }.encode();
        prop_assert_eq!(Bundle::decode(&enc(&deep)).unwrap_err(), if deep.depth() > BUNDLE_DEPTH_MAX { BundleError::Depth } else { BundleError::Truncated });
    }

    /// Leaf reservation (SPEC-82): bundles that satisfy the block rules never crowd out a leaf
    /// transfer of valid weight.
    #[test]
    fn bundles_never_crowd_out_a_leaf(bundles in prop::collection::vec((0u64..2_000_000, 0u64..=PROOF_BYTES_MAX, 0u64..=PROOF_BYTES_MAX, any::<bool>()), 0..3), leaf_bytes in 0u64..20_000, pa in 0u64..700_000, pb in 0u64..700_000) {
        let txs: Vec<TxWeight> = bundles.iter().map(|&(b, x, y, rc)| if rc { TxWeight { kind: TxKind::RecursionClaim, bytes: b % 10_000, proofs: vec![x] } } else { TxWeight { kind: TxKind::Bundle, bytes: b, proofs: vec![x, y] } }).collect();
        let leaf = TxWeight { kind: TxKind::Leaf, bytes: leaf_bytes, proofs: vec![pa, pb] };
        prop_assume!(check_block_weight(0, &txs).is_ok());
        prop_assume!(check_block_weight(0, &[leaf.clone()]).is_ok());
        let mut with = txs.clone();
        with.push(leaf);
        // Since 0.3.1 (W-1, W-2): with a byte reserve beside the weight reserve, and recursion
        // claims counted with the bundles, any valid leaf fits beside any valid set of bundles.
        prop_assert_eq!(check_block_weight(0, &with), Ok(()));
    }

    /// W-2: a recursion claim with a proof of any valid length fits a block by itself.
    #[test]
    fn a_recursion_claim_always_fits(bytes in 0u64..10_000, proof in 0u64..=PROOF_BYTES_MAX) {
        prop_assert_eq!(check_block_weight(80, &[TxWeight { kind: TxKind::RecursionClaim, bytes, proofs: vec![proof] }]), Ok(()));
    }

    /// Outflow caps as fractions of the value cap (S-5, SPEC-83).
    #[test]
    fn outflow_caps_follow_the_value_cap(cap in any::<u64>(), more in any::<u64>(), h in 0u32..2_000_000) {
        let (k, ks) = outflow_caps(cap);
        prop_assert!(ks <= k && k <= cap);
        prop_assert!(cap == 0 || k < cap);
        let (k2, ks2) = outflow_caps(cap.saturating_add(more));
        prop_assert!(k2 >= k && ks2 >= ks);
        // One K per window: every height of a window reads the cap at the window's first height.
        let h_act = 1_000u32;
        let ws = window_start(h_act + h, h_act);
        prop_assert!(ws <= h_act + h && h_act + h - ws < OUTFLOW_WINDOW && (ws - h_act) % OUTFLOW_WINDOW == 0);
        prop_assert_eq!(window_start(ws, h_act), ws);
    }

    /// Bounties (R-15, SPEC-84, SPEC-105): a share of the pool with a floor; only the claim's
    /// outputs at once; the rest from a settlement, net of lambda times the over-claim.
    #[test]
    fn bounty_arithmetic(pool in any::<u64>(), permille in 0u64..=1000, at_claim in any::<u64>(), claims in prop::collection::vec(0u64..1_000_000, 0..5), over in 0u128..3_000_000, avail in 0u128..3_000_000) {
        let e = bounty_entitlement(pool, permille, BOUNTY_MIN);
        prop_assert!(e >= BOUNTY_MIN && e >= (pool as u128 * permille as u128 / 1000) as u64);
        let (now, later) = bounty_split(e, at_claim);
        prop_assert!(now <= at_claim && now + later == e);
        let paid = bounty_shares(&claims, over, BOUNTY_NET_LAMBDA, avail);
        let total: u128 = claims.iter().map(|&c| c as u128).sum();
        prop_assert!(paid.iter().zip(&claims).all(|(p, c)| p <= c));
        // SPEC-129 (I-2): capped by the sources first, then netted.
        prop_assert_eq!(paid.iter().map(|&p| p as u128).sum::<u128>(), total.min(avail).saturating_sub(over * BOUNTY_NET_LAMBDA as u128));
    }

    /// I-1 (SPEC-105): with the whole deferred part netted by lambda = 2, a finder who took
    /// T > 0 before firing receives less than firing at once whenever T < E - now, and at
    /// most `now` beyond the theft otherwise. Unclaimed honest value L masks up to L.
    #[test]
    fn steal_then_fire_never_beats_firing_at_once(pool in 0u64..=RATCHET_CMAX, t in 1u128..(RATCHET_CMAX as u128), l in 0u128..(RATCHET_CMAX as u128)) {
        let e = bounty_entitlement(pool, BOUNTY_FREEZE_PERMILLE, BOUNTY_MIN);
        let now = BOUNTY_AT_CLAIM;
        let all = (e - now) as u128;
        let pay = finder_payoff(t, t, e, now, BOUNTY_NET_LAMBDA, all);
        if t < (e - now) as u128 { prop_assert!(pay < e as u128); } else { prop_assert_eq!(pay, t + now as u128); }
        let masked = finder_payoff(t, t.saturating_sub(l), e, now, BOUNTY_NET_LAMBDA, all);
        prop_assert!(masked <= (e as u128 + l).max(t + now as u128));
    }

    /// I-2 (SPEC-129): whatever the sources `a` hold, with `D = min(E - now, a)`, a finder
    /// who took `0 < T <= D` before firing receives less than firing at once (`now + D`),
    /// and the 0.3.3 order (net, then cap) pays more than that whenever `λT <= E - now - a`.
    #[test]
    fn capping_before_netting_keeps_firing_at_once_best(pool in 0u64..=RATCHET_CMAX, t in 1u128..(RATCHET_CMAX as u128), a in 0u128..(RATCHET_CMAX as u128)) {
        let e = bounty_entitlement(pool, BOUNTY_FREEZE_PERMILLE, BOUNTY_MIN);
        let now = BOUNTY_AT_CLAIM;
        let d = ((e - now) as u128).min(a);
        let at_once = finder_payoff(0, 0, e, now, BOUNTY_NET_LAMBDA, a);
        prop_assert_eq!(at_once, now as u128 + d);
        let pay = finder_payoff(t, t, e, now, BOUNTY_NET_LAMBDA, a);
        if t <= d { prop_assert!(pay < at_once); }
        prop_assert!(pay <= t.max(d) + now as u128);
        let old = finder_payoff_netted_first(t, t, e, now, BOUNTY_NET_LAMBDA, a);
        if BOUNTY_NET_LAMBDA as u128 * t <= (e - now) as u128 - d { prop_assert!(old > at_once); }
    }

    /// SPEC-127, SPEC-131: from activation the pool holds the funded note's value, so firing
    /// it alone leaves every honest claim covered; while the note is unspent the over-claim
    /// counts it, so the note's value never hides a theft.
    #[test]
    fn the_funded_note_is_backed_and_never_hides_theft(h in 0u64..=RATCHET_C0, t in 0u64..=CANARY_VALUE, claims_forger in any::<bool>()) {
        let b0 = Pool::at_activation().balance;
        prop_assert_eq!(b0, CANARY_VALUE);
        let bf = b0 + h - BOUNTY_AT_CLAIM;
        let rest = CANARY_VALUE - BOUNTY_AT_CLAIM;
        let mut claims = vec![FrozenClaim { value: h, created: 0, late: false }];
        if claims_forger { claims.push(FrozenClaim { value: rest, created: 0, late: false }); }
        let (paid, _, over) = settle_frozen(bf, 0, &claims);
        prop_assert_eq!(paid[0], h);
        prop_assert_eq!(over, 0);
        // The note unspent, T taken by forged withdrawals, every honest claim made.
        let bf = b0 + h - t;
        prop_assert_eq!(over_claim(h as u128, bf, true), t as u128);
        prop_assert_eq!(over_claim(h as u128, bf, false), 0);
    }
}

/// O-3 (SPEC-128): the bound counts the freezing block and the exempt withdrawal; both
/// traces of `safety.json` attain it exactly where 0.3.3's form fell short.
#[test]
fn the_extraction_bound_counts_the_freezing_block() {
    let k_of = |w: u32| outflow_caps(ratchet_cap(w * OUTFLOW_WINDOW, 0, RATCHET_C0, RATCHET_P, RATCHET_CMAX, None));
    let a = 2 * OUTFLOW_WINDOW;
    let (k2, ks2) = k_of(2);
    let (_, ks3) = k_of(3);
    // Freeze in the break block: Ks of that window and the exempt withdrawal.
    assert_eq!(extraction_bound(a, a, a.checked_sub(EXIT_MATURITY), 0, &k_of, true), ks2 as u128 + BOUNTY_AT_CLAIM as u128);
    assert_eq!(extraction_bound_0_3_3(a, a, a.checked_sub(EXIT_MATURITY + 1), 0, &k_of, 0), 0);
    // A maturing output whose maturity ends in the freezing block.
    let e = a + EXIT_MATURITY;
    let want = ks2 as u128 + (k2 - ks2) as u128 + ks3 as u128 + BOUNTY_AT_CLAIM as u128;
    assert_eq!(extraction_bound_0_3_4(a, e, Some(e - EXIT_MATURITY), 0, &k_of, 0, true), want);
    // Since 0.4 (SPEC-148, O-4) the window's fee budget `Kf` is added for the window of [a, E_m).
    assert_eq!(extraction_bound(a, e, Some(e - EXIT_MATURITY), 0, &k_of, true), want + fee_budget(k2) as u128);
    assert_eq!(extraction_bound_0_3_3(a, e, Some(e - EXIT_MATURITY - 1), 0, &k_of, 0), ks2 as u128);
}

/// I-3 (SPEC-130): the region at the provisional values: one window only, and only with
/// the pool at least `κι/σ` of the cap once `BOUNTY_MIN` no longer covers `Ks`, and only
/// while the sources outside the pool cover `Ks`.
#[test]
fn the_incentive_region_at_the_provisional_values() {
    let p = RegionParams::provisional();
    let a0 = bounty_sources_at_activation();
    let c0 = RATCHET_C0;
    assert!(incentive_region(c0, c0, 1, 0, a0, p).holds());
    assert!(!incentive_region(c0, c0, 2, 0, a0, p).r1);
    assert!(incentive_region(2 * c0, 2 * c0 * 32 / 100, 1, 0, a0, p).holds());
    assert!(!incentive_region(2 * c0, 2 * c0 * 30 / 100, 1, 0, a0, p).holds());
    assert!(!incentive_region(5 * c0, 5 * c0, 1, 0, a0, p).holds());
    for n in 2..=8 {
        for cap in [c0, 2 * c0, 4 * c0, RATCHET_CMAX] {
            assert!(!incentive_region(cap, cap, n, 0, a0, p).holds(), "N = {n} never inside at the provisional values");
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]
    /// R1 to R3 are what they say: inside the region no quiet theft of at most `Q(N)`
    /// beats firing at once when the over-claim is measured in full (`L = 0`).
    #[test]
    fn inside_the_region_firing_at_once_wins(cap in RATCHET_C0..=RATCHET_CMAX, frac in 1u64..=1000, n in 1u32..4, t in 1u128..(RATCHET_CMAX as u128)) {
        let p = RegionParams::provisional();
        let pool = (cap as u128 * frac as u128 / 1000) as u64;
        let a0 = bounty_sources_at_activation();
        let r = incentive_region(cap, pool, n, 0, a0, p);
        if r.holds() {
            let t = t % (r.q + 1);
            prop_assume!(t > 0);
            let e = bounty_entitlement(pool, BOUNTY_FREEZE_PERMILLE, BOUNTY_MIN);
            let at_once = finder_payoff(0, 0, e, BOUNTY_AT_CLAIM, BOUNTY_NET_LAMBDA, a0 as u128);
            // The entitlement after the theft is read from the smaller pool: no larger.
            let e_after = bounty_entitlement(pool - t as u64, BOUNTY_FREEZE_PERMILLE, BOUNTY_MIN);
            prop_assert!(finder_payoff(t, t, e_after, BOUNTY_AT_CLAIM, BOUNTY_NET_LAMBDA, a0 as u128) < at_once);
        }
    }

    /// The canary reserve (SPEC-106): every pausing canary can be paid at its claim, whatever
    /// deferred payments came before; the reserve never goes below zero.
    #[test]
    fn canary_reserve_keeps_the_claims_back(ops in prop::collection::vec((0u8..3, any::<u64>()), 0..20)) {
        let mut r = CanaryReserve::default();
        for (op, x) in ops {
            match op {
                0 => { r.accrue(x % 1_000_000_000_000); }
                1 => { let _ = r.pay_deferred(x); }
                _ => { if r.unfired > 0 { prop_assert_eq!(r.pay_claim(BOUNTY_AT_CLAIM), Ok(BOUNTY_AT_CLAIM)); } }
            }
            prop_assert!(r.balance >= r.unfired as u64 * BOUNTY_AT_CLAIM);
        }
    }

    /// K-1 (SPEC-102): once both systems' claims stand, the pool is frozen; a release of one
    /// system in between makes the other's claim a pause again.
    #[test]
    fn both_systems_shown_broken_freeze(seq in prop::collection::vec(0u8..4, 0..8)) {
        let mut st = SystemCanaries::default();
        let mut frozen = false;
        for x in seq {
            match x {
                0 | 1 => {
                    let s = x as usize;
                    let other = st.standing[1 - s];
                    match st.accept(s) {
                        Some(CanaryEffect::Freeze) => { prop_assert!(other); frozen = true; }
                        Some(CanaryEffect::Pause) => prop_assert!(!other),
                        None => {}
                    }
                }
                _ => { st.release((x - 2) as usize); }
            }
            if st.standing == [true, true] { prop_assert!(frozen); }
        }
    }

    /// A single-system canary pauses at once and never shortens a pause (SPEC-85),
    /// and since 0.4.1 leaves the cool-down as it was (SPEC-157, P-2).
    #[test]
    fn canary_pause(end in 0u32..20_000, cool in 0u32..40_000, h in 0u32..20_000) {
        let mut st = Pause { end, cool_end: cool };
        st.canary(h);
        prop_assert!(st.end >= end && (h..=h + PAUSE_BLOCKS).all(|x| st.paused(x)));
        prop_assert_eq!(st.cool_end, cool);
    }

    /// P-2 (SPEC-157): after canary pauses alone, the miners' signal is never
    /// refused, at any height: no stretch of refusal exists that the holder of a
    /// canary claim could place.
    #[test]
    fn p2_canary_never_makes_the_cool_down_refuse_miners(hs in proptest::collection::vec(0u32..20_000, 1..4), s in 0u32..30_000) {
        let mut st = Pause::default();
        for h in hs { st.canary(h); }
        prop_assert!(st.signal_accepted(s));
    }
}

#[test]
fn the_full_tree_holds_4096_transfers() {
    // Since 0.4.9 (SPEC-201): sub-bundles of 4 under five merge levels of 4.
    let full = (0..5).fold(Node::sub(4, vec![]), |t, _| Node::merge(vec![t; 4]));
    assert_eq!((full.transfers(), full.depth(), full.proofs()), (4_096, BUNDLE_DEPTH_MAX, 5_461));
    assert_eq!(BUNDLE_LEAVES_MAX * BUNDLE_ARITY_MAX.pow(BUNDLE_DEPTH_MAX as u32), 4_096);
    // BUNDLE_TRANSFERS_MAX and MAX_TREE_PROOFS are kept and unreachable within the shape.
    assert!(full.transfers() < BUNDLE_TRANSFERS_MAX && full.proofs() < MAX_TREE_PROOFS);
    assert_eq!(decode_tree(&encode_tree(&full)), Ok(full.clone()));
    // A sixth level, a merge of 5 and a sub-bundle of 5 are refused.
    let six = Node::merge(vec![full.clone()]);
    assert_eq!(decode_tree(&encode_tree(&six)), Err(BundleError::Depth));
    assert_eq!(decode_tree(&encode_tree(&Node::merge(vec![Node::sub(1, vec![]); 5]))), Err(BundleError::Arity));
    assert_eq!(decode_tree(&encode_tree(&Node::sub(5, vec![]))), Err(BundleError::Count));
    // The node's total check stays: a tree outside the shape is refused by it alone.
    let over = Node::merge(vec![Node::merge(vec![Node::merge(vec![Node::sub(16, vec![]); 16]); 16]); 5]);
    assert_eq!(check_tree(&over), Err(BundleError::Transfers));
    let lpis = vec![[7u8; 32]; 4_096];
    assert_ne!(bundle_statement(&full, &lpis, 0), [0u8; 32]);
}

#[test]
fn outflow_caps_at_activation_equal_the_fixed_amounts_of_0_2_2() {
    assert_eq!(outflow_caps(RATCHET_C0), (RATCHET_C0 / 8, RATCHET_C0 / 32));
}

#[test]
fn the_recursion_canary_leaf_fails_a_precheck_in_both_modes() {
    let mut seen = BTreeSet::new();
    for system in [SYSTEM_A, SYSTEM_B] {
        for mode in [0u8, 1] {
            for vout in [&[0u8][..], &[1, 2, 3][..]] {
                let p = recursion_canary_public(BRANCH_ID, NET_MAIN, system, vout, mode);
                assert_eq!(precheck(&p, mode), Err("C0"));
                assert!(seen.insert(recursion_canary_statement(BRANCH_ID, NET_MAIN, system, vout, mode)));
            }
        }
    }
    let roots = yugen_ref::tree::canary_roots_single();
    assert!(roots.iter().all(|r| *r != yugen_ref::tree::canary_root()) && roots[0] != roots[1] && roots[1] != roots[2]);
}

#[test]
fn leaf_fee_flag() {
    let (b, _) = sample();
    let mut t = b.records[3].transfer.clone();
    let f = t.fee();
    t.aux_flags = FLAG_LEAFFEE;
    assert_eq!(t.fee(), f + LEAF_PROOF_FEE);
    assert_eq!(LEAF_PROOF_FEE, WEIGHT_RATE * LEAF_RESERVE / 1000);
    assert_eq!(FLAG_MASK, 0x01ff);
    let enc = t.encode();
    assert_eq!(yugen_ref::transfer::Transfer::decode(&enc).unwrap(), t);
}

/// Every bit of the anchor table and of the tree (shape, counts, shares, host scripts)
/// is refused or changes the statement: a merging host cannot alter another's record.
#[test]
fn every_bit_of_the_anchor_table_and_the_tree_is_bound() {
    let (b, stmt) = sample();
    let enc = b.encode();
    let first_record = enc.len() - 64 - b.records.iter().map(|r| {
        let one = Bundle { records: vec![r.clone()], ..b.clone() }.encode().len();
        let none = Bundle { records: vec![], ..b.clone() }.encode().len();
        one - none
    }).sum::<usize>();
    assert!(first_record > 2 + 65 * b.anchors.len() + 20);
    let (mut refused, mut changed) = (0, 0);
    for i in 0..first_record {
        for bit in 0..8 {
            let mut e = enc.clone();
            e[i] ^= 1 << bit;
            match Bundle::decode(&e).and_then(|b2| bundle_views(&b2, BRANCH_ID, NET_MAIN, H_BLOCK, 0)) {
                Err(_) => refused += 1,
                Ok((_, s2)) => {
                    assert_ne!(&s2, stmt, "bit {bit} of byte {i} is bound by nothing");
                    changed += 1;
                }
            }
        }
    }
    assert!(refused > 0 && changed > 1000, "{refused} {changed}");
}

/// The depth cell (SPEC-73): 0 for a sub-bundle, 1 for a merge of sub-bundles, 2 for a merge
/// that holds a merge, written from the layout of §15.3.
#[test]
fn the_depth_cell_is_the_merge_level() {
    use yugen_ref::hash::{h, hvar, Dom};
    let lp = [[1u8; 32], [2u8; 32], [3u8; 32]];
    let s = |_i: usize| Node::sub(1, vec![]);
    // Since 0.3.2 (SPEC-109) the sixth cell, LE32(proofs), ends the 72-byte body: a sub-bundle
    // of one leaf counts 2, a merge of two of them 5, a merge of that and one more 8.
    let node = |depth: u8, count: u16, content: B32, attr: B32, proofs: u32| h(Dom::BundleNode, &[&[depth, 0], &count.to_le_bytes(), &content, &attr, &proofs.to_le_bytes()]);
    // Since 0.5.1 (SPEC-208) the attr cell of every node is H_node-recs over four record
    // cells, each 32 zero bytes when unclaimed: one value for sub-bundles and merges.
    let rec = h(Dom::NodeRecs, &[&[0u8; 128]]);
    let d0: Vec<B32> = lp.iter().map(|l| node(0, 1, hvar(Dom::BundleList, l), rec, 2)).collect();
    let m1 = node(1, 2, hvar(Dom::BundleKids, &[d0[0], d0[1]].concat()), rec, 5);
    let m2 = node(2, 2, hvar(Dom::BundleKids, &[m1, d0[2]].concat()), rec, 8);
    assert_eq!(bundle_statement(&s(0), &lp[..1], 0), d0[0]);
    assert_eq!(bundle_statement(&Node::merge(vec![s(0), s(1)]), &lp[..2], 0), m1);
    assert_eq!(bundle_statement(&Node::merge(vec![Node::merge(vec![s(0), s(1)]), s(2)]), &lp, 0), m2);
}

// ---------------------------------------------------------------------------
// Block-level rules since 0.3.1 (B-1 to B-4, O-1): queue service, voiding,
// undo of every block, the cap on one withdrawal, released exit claims.

mod blocks {
    use super::*;
    use yugen_ref::block::*;

    #[derive(Clone, Debug)]
    enum Op {
        Leaf(u64),
        Release(u64),
        Freeze,
    }

    fn arb_block() -> impl Strategy<Value = (u32, Vec<Op>, bool)> {
        let k = 125_000_000_000u64;
        let op = prop_oneof![
            4 => (1u64..k + k / 5).prop_map(Op::Leaf),
            3 => (1u64..k + k / 5).prop_map(Op::Release),
            1 => Just(Op::Freeze),
        ];
        (1u32..1_500, prop::collection::vec(op, 0..4), any::<bool>())
    }

    fn benv(h: u32) -> BlockEnv {
        BlockEnv { h, window: h / OUTFLOW_WINDOW, cap: 1_000_000_000_000, k: 125_000_000_000, ks: 31_250_000_000, maturity: EXIT_MATURITY }
    }

    /// Transparent value created by the pool rules, plus the pool balance, plus the
    /// fees taken. A voided output leaves the first term and enters the second (B-2);
    /// its frozen-mode claim is a claim on the second, not more value.
    fn value(c: &Chain, fees: u64) -> u128 {
        c.pool.utxos.iter().filter(|(o, _)| c.created.contains_key(o)).map(|(_, u)| u.value as u128).sum::<u128>()
            + c.pool.balance as u128
            + fees as u128
    }

    proptest! {
        #![proptest_config(cfg(256))]
        /// Conservation (B-1, B-2, O-1), every queue entry servable (B-4), voided value
        /// credited back (B-2), and disconnect restoring the exact state, G, I and the
        /// window included, for blocks with or without bundles (B-3).
        #[test]
        fn block_rules(g0 in 0u64..=125_000_000_000, blocks in prop::collection::vec(arb_block(), 1..8)) {
            let start = Chain { pool: Pool { balance: 900_000_000_000, commitments: 10, gross: g0, ..Pool::default() }, window: 4, ..Chain::default() };
            let mut c = start.clone();
            let mut h = 5_000u32;
            let (mut fees, mut n) = (0u64, 0u32);
            let mut undos: Vec<(BlockUndo, u64)> = Vec::new();
            let total = value(&c, 0);
            for (dh, ops, back) in blocks {
                h += dh;
                let be = benv(h);
                let mut items = Vec::new();
                let mut fee = 0u64;
                for op in &ops {
                    n += 1;
                    items.push(match op {
                        Op::Leaf(a) => { fee += BASE_FEE; Item::Leaf { txid: b32("p-leaf", n), transfer: TView { nf: [b32("p-nf", 2 * n), b32("p-nf", 2 * n + 1)], fee: BASE_FEE, class_fee: BASE_FEE, vb_in: 0, vb_out: *a, vin: vec![], vout: vec![*a] } } }
                        Op::Release(a) => Item::Release { txid: b32("p-rel", n), amount: *a },
                        Op::Freeze => Item::Freeze,
                    });
                }
                let before = c.clone();
                let claims_before: u64 = c.claims.iter().map(|x| x.0).sum();
                match connect_block(&mut c, &be, &items) {
                    Ok((u, r)) => {
                        fees += fee;
                        let claims_after: u64 = c.claims.iter().map(|x| x.0).sum();
                        prop_assert_eq!(claims_after - claims_before, r.voided);
                        // The pool backs the voided outputs' claims (B-2).
                        if r.voided > 0 { prop_assert!(c.pool.balance >= claims_after); }
                        // Serving moves nothing between the pool and the outputs (B-1).
                        prop_assert_eq!(value(&c, fees), total);
                        prop_assert!(c.pool.queue.iter().all(|q| q.2 <= be.k));
                        prop_assert!(c.pool.gross <= be.k && c.pool.immediate <= be.ks);
                        if back {
                            let mut d = c.clone();
                            disconnect_block(&mut d, &u);
                            prop_assert_eq!(&d, &before);
                        }
                        undos.push((u, fee));
                    }
                    Err(_) => prop_assert_eq!(&c, &before),
                }
            }
            while let Some((u, fee)) = undos.pop() {
                disconnect_block(&mut c, &u);
                fees -= fee;
                prop_assert_eq!(value(&c, fees), total);
            }
            prop_assert_eq!(c, start);
        }
    }
}

/// A depth-3 tree under a root of `m2` merges, each of up to 16 merges: `leaves` transfers
/// in `subs` sub-bundles spread evenly over `m1` level-1 merges.
fn spread(leaves: usize, subs: usize, m1: usize) -> Node {
    let counts: Vec<u8> = (0..subs).map(|i| (leaves / subs + usize::from(i < leaves % subs)) as u8).collect();
    let per: Vec<usize> = (0..m1).map(|i| subs / m1 + usize::from(i < subs % m1)).collect();
    let mut at = 0;
    let ones: Vec<Node> = per
        .iter()
        .map(|&k| {
            let n = Node::merge(counts[at..at + k].iter().map(|&c| Node::sub(c, vec![])).collect());
            at += k;
            n
        })
        .collect();
    Node::merge(ones.chunks(16).map(|c| Node::merge(c.to_vec())).collect())
}

fn nodes(t: &Node) -> u32 {
    match t {
        Node::Sub { .. } => 1,
        Node::Merge { kids: k, .. } => 1 + k.iter().map(nodes).sum::<u32>(),
    }
}

/// SPEC-109: the proof count of a tree, the bound it is held to, and the trees at the bound.
#[test]
fn the_proof_count_is_bounded_by_max_tree_proofs() {
    let s8 = || Node::sub(8, vec![]);
    let m = |k: Vec<Node>| Node::merge(k);
    // The canonical full tree, and the most proofs sub-bundles of 8 allow (256 merges of 8).
    let full = m(vec![m(vec![m(vec![s8(); 16]); 16]); 8]);
    let most8 = m(vec![m(vec![m(vec![s8(); 8]); 16]); 16]);
    assert_eq!((full.transfers(), full.proofs()), (16_384, 18_569));
    assert_eq!((most8.transfers(), most8.proofs()), (16_384, 18_705));
    assert!(most8.proofs() <= MAX_TREE_PROOFS && check_tree(&most8).is_ok());
    // Within the transfer limit the most is 4,096 sub-bundles of 4 under 273 merges.
    let most = spread(16_384, 4_096, 256);
    assert_eq!((most.transfers(), most.proofs(), most.depth()), (16_384, 20_753, 3));
    assert_eq!(check_tree(&most), Err(BundleError::Proofs));
    // The shape limits of 0.4.8 (16/16/3): 16 x 4,096 leaves, 4,096 sub-bundles, 273 merges.
    let shape_max = (16 * 16usize.pow(3) + 16usize.pow(3) + 273) as u32;
    assert_eq!(shape_max, 69_905);
    // The bound itself: 20,000 is accepted and 20,001 refused.
    let at = spread(16_384, 3_343, 256);
    let over = spread(16_384, 3_344, 256);
    assert_eq!((at.proofs(), over.proofs()), (MAX_TREE_PROOFS, MAX_TREE_PROOFS + 1));
    // Since 0.4.9 (SPEC-201) these trees are outside the shape: the bound is checked by
    // check_tree alone, and decoding refuses them for their arity first.
    assert_eq!((check_tree(&at), check_tree(&over)), (Ok(()), Err(BundleError::Proofs)));
    assert_eq!(decode_tree(&encode_tree(&over)), Err(BundleError::Arity));
    // The count is a cell of every node digest: one more merge level over the same leaves is
    // another statement, as is the same shape with one sub-bundle split.
    let lp: Vec<B32> = (0..3).map(|i| b32("pc", i)).collect();
    let a = m(vec![Node::sub(3, vec![])]);
    let b = m(vec![Node::sub(1, vec![]), Node::sub(2, vec![])]);
    assert_eq!((a.proofs(), b.proofs()), (5, 6));
    assert_ne!(bundle_statement(&a, &lp, 0), bundle_statement(&b, &lp, 0));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(200))]
    /// SPEC-109: the proof count is the recurrence of §15.3 (leaves plus nodes), and the
    /// tree field is refused for it exactly when the transfer total is within its limit and
    /// the count is above `MAX_TREE_PROOFS`.
    #[test]
    fn the_proof_count_is_leaves_plus_nodes(leaves in 1usize..=16_384, extra in 0usize..4_096, m1 in 1usize..=256) {
        let subs = (leaves.div_ceil(16)).max(m1).max(((leaves.div_ceil(16)) + extra).min(leaves).min(16 * m1));
        prop_assume!(subs >= m1 && subs <= 16 * m1 && leaves >= subs && leaves <= 16 * subs);
        let t = spread(leaves, subs, m1);
        prop_assert_eq!(t.proofs(), t.transfers() as u32 + nodes(&t));
        prop_assert_eq!(t.transfers(), leaves);
        // Since 0.4.9 (SPEC-201) these trees lie outside the shape; the bound is check_tree's.
        let want = if t.proofs() > MAX_TREE_PROOFS { Err(BundleError::Proofs) } else { Ok(()) };
        prop_assert_eq!(check_tree(&t), want);
    }
}

/// SPEC-132: W4's limits are derived from the leaf rows. A leaf transfer of the largest size
/// fits, also beside bundles at W5's limit; one byte more in any part is refused; the 0.3.3
/// constant refused every measured leaf pair.
#[test]
fn leaf_limits_are_derived_from_the_leaf_rows() {
    assert_eq!(LEAF_RESERVE, (LEAF_PROOF_MAX_A + LEAF_PROOF_MAX_B + LEAF_BYTES_RESERVE).div_ceil(1000) * 1000);
    assert_eq!(LEAF_PROOF_FEE, WEIGHT_RATE * LEAF_RESERVE / 1000);
    let leaf = |bytes, a, b| TxWeight { kind: TxKind::Leaf, bytes, proofs: vec![a, b] };
    let max = leaf(LEAF_BYTES_RESERVE, LEAF_PROOF_MAX_A, LEAF_PROOF_MAX_B);
    assert_eq!(check_block_weight(0, &[max.clone()]), Ok(()));
    let bundle = TxWeight { kind: TxKind::Bundle, bytes: BLOCK_WEIGHT_MAX - LEAF_RESERVE - 1_787_904, proofs: vec![729_088, 1_058_816] };
    assert_eq!(check_block_weight(0, &[bundle, max.clone()]), Ok(()));
    assert_eq!(check_block_weight(0, &[leaf(LEAF_BYTES_RESERVE + 1, LEAF_PROOF_MAX_A, LEAF_PROOF_MAX_B)]), Err(WeightError::LeafBytes));
    assert_eq!(check_block_weight(0, &[leaf(LEAF_BYTES_RESERVE, LEAF_PROOF_MAX_A + 1, LEAF_PROOF_MAX_B)]), Err(WeightError::LeafProofA));
    assert_eq!(check_block_weight(0, &[leaf(LEAF_BYTES_RESERVE, LEAF_PROOF_MAX_A, LEAF_PROOF_MAX_B + 1)]), Err(WeightError::LeafProofB));
    for (a, b) in [(600_340, 583_680), (692_504, 583_680), (LEAF_PROOF_MAX_A, LEAF_PROOF_MAX_B)] {
        assert_eq!(check_block_weight(0, &[leaf(LEAF_BYTES_RESERVE, a, b)]), Ok(()));
        assert_eq!(check_block_weight_with(0, &[leaf(LEAF_BYTES_RESERVE, a, b)], LeafLimits::v0_3_3()), Err(WeightError::LeafWeight));
    }
    let claim_b = |p| TxWeight { kind: TxKind::ClaimB, bytes: LEAF_BYTES_RESERVE, proofs: vec![p] };
    assert_eq!(check_block_weight(0, &[claim_b(LEAF_PROOF_MAX_B)]), Ok(()));
    assert_eq!(check_block_weight(0, &[claim_b(LEAF_PROOF_MAX_B + 1)]), Err(WeightError::LeafProofB));
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]
    /// SPEC-132: a leaf transfer within the per-proof and byte limits is within LEAF_RESERVE,
    /// whatever its parts: the reserve is their sum, rounded up.
    #[test]
    fn leaf_parts_within_their_limits_fit_the_reserve(bytes in 0..=LEAF_BYTES_RESERVE, a in 0..=LEAF_PROOF_MAX_A, b in 0..=LEAF_PROOF_MAX_B) {
        prop_assert_eq!(check_block_weight(0, &[TxWeight { kind: TxKind::Leaf, bytes, proofs: vec![a, b] }]), Ok(()));
    }
}

/// O-4 (SPEC-148) with O-5's fix (SPEC-156): every block pays out at most
/// `kf = floor(Kf / OUTFLOW_WINDOW)` of fee income, so a window pays at most `Kf`;
/// what a block does not pay goes to the canary reserve, and the miner's and
/// hosts' parts add up to what is paid.
#[test]
fn fee_outflow_pays_at_most_kf_a_block_and_kf_a_window() {
    let (k, _) = outflow_caps(RATCHET_C0);
    let kf = fee_budget(k);
    let kb = fee_budget_per_block(kf);
    assert!(kb as u128 * OUTFLOW_WINDOW as u128 <= kf as u128);
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || { x ^= x << 13; x ^= x >> 7; x ^= x << 17; x };
    for _ in 0..50 {
        let mut paid = 0u64;
        let mut total_income = 0u128;
        let mut to_reserve = 0u128;
        for _ in 0..OUTFLOW_WINDOW {
            let fees = next() % if next() % 2 == 0 { 2_000_000_000_000 } else { 120_000_000 };
            let income = fees - fees * CANARY_RESERVE_PERMILLE / 1000;
            let h1 = income / 2 * (next() % 2);
            let owed = [h1, (income - h1) / 3];
            let r = fee_outflow_0_4_1(fees, &owed, kb);
            assert_eq!(r.paid, r.income.min(kb));
            assert_eq!(r.miner + r.hosts.iter().sum::<u64>(), r.paid);
            for (h, o) in r.hosts.iter().zip(owed) {
                assert!(*h <= o);
            }
            paid += r.paid;
            total_income += r.income as u128;
            to_reserve += r.over_budget as u128;
        }
        assert!(paid <= kf);
        assert_eq!(total_income, paid as u128 + to_reserve);
    }
}

/// O-5 (SPEC-156): what one block's miner is paid does not depend on what any
/// earlier block of the window paid, so the first miner cannot spend later
/// miners' budget; under 0.4's window counter it could.
#[test]
fn o5_no_block_spends_another_blocks_fee_budget() {
    let (k, _) = outflow_caps(RATCHET_C0);
    let kf = fee_budget(k);
    let kb = fee_budget_per_block(kf);
    let honest = 100 * BASE_FEE;
    let own = 2 * (kf + kf / 49);
    let alone = fee_outflow_0_4_1(honest, &[], kb).paid;
    // Block 0's miner adds its own fees; block 1 is paid as if alone.
    let _ = fee_outflow_0_4_1(honest + own, &[], kb);
    assert_eq!(fee_outflow_0_4_1(honest, &[], kb).paid, alone);
    assert!(alone > 0);
    // 0.4: block 0 pays itself the whole window budget and block 1 gets nothing.
    let x0 = fee_outflow_0_4_1(honest + own, &[], u64::MAX).income;
    let p0 = fee_paid_0_4(x0, kf, 0);
    assert_eq!(p0, kf);
    assert_eq!(fee_paid_0_4(fee_outflow_0_4_1(honest, &[], u64::MAX).income, kf, p0), 0);
}

/// §13.3.5 (SPEC-158): honest bundled transfers at `BASE_FEE` reach the block's
/// fee budget above 581 a block at the provisional values; the leaf route never.
#[test]
fn fee_budget_thresholds_at_provisional_values() {
    let (k, _) = outflow_caps(RATCHET_C0);
    let kb = fee_budget_per_block(fee_budget(k));
    let at = |n: u64, f: u64| fee_outflow_0_4_1(n * f, &[], kb);
    assert_eq!(at(581, BASE_FEE).over_budget, 0);
    assert!(at(582, BASE_FEE).over_budget > 0);
    assert_eq!(at(72, 8 * BASE_FEE).over_budget, 0);
    assert!(at(73, 8 * BASE_FEE).over_budget > 0);
    assert_eq!(at(2, 8 * BASE_FEE + LEAF_PROOF_FEE).over_budget, 0);
}

/// SPEC-167 (option (v), the lead architect's ruling): a block's fee income above
/// `kf` is paid up to `af` more, never beyond the room the gross cap has left, and
/// that excess is counted to `G`; the part within `kf` is as under 0.4.1 whatever
/// `G` holds. Over a window, withdrawals and excess together stay within `K` and
/// the base part within `Kf`: the forger's bound `K + Kf` is unchanged.
#[test]
fn v_fee_excess_counted_to_g_within_k() {
    let (k, _) = outflow_caps(RATCHET_C0);
    let kf = fee_budget(k);
    let kb = fee_budget_per_block(kf);
    let af = fee_excess_per_block(k);
    assert_eq!(af, (k * OUTFLOW_FEE_EXCESS_PERMILLE / 1000) / OUTFLOW_WINDOW as u64);
    let mut x = 0x2545_f491_4f6c_dd1du64;
    let mut next = || { x ^= x << 13; x ^= x >> 7; x ^= x << 17; x };
    for _ in 0..40 {
        let (mut g, mut base_sum, mut excess_sum, mut withdrawn) = (0u64, 0u64, 0u64, 0u64);
        for _ in 0..OUTFLOW_WINDOW {
            // withdrawals of the block, counted to G while they fit (the rest would queue)
            let w = next() % (k / 300);
            if g + w <= k { g += w; withdrawn += w; }
            let fees = next() % if next() % 2 == 0 { 1_000_000_000 } else { 60_000_000 };
            let g0 = g;
            let r = fee_outflow(fees, &[], kb, af, k, &mut g);
            assert_eq!(r.base, r.income.min(kb));
            assert_eq!(r.base, fee_outflow_0_4_1(fees, &[], kb).paid);
            assert_eq!(r.excess, (r.income - r.base).min(af).min(k - g0));
            assert_eq!(g, g0 + r.excess);
            assert_eq!(r.paid, r.base + r.excess);
            assert_eq!(r.paid + r.over_budget, r.income);
            base_sum += r.base;
            excess_sum += r.excess;
            assert!(g <= k);
        }
        assert!(base_sum <= kf);
        assert!(withdrawn + excess_sum <= k);
        assert!(excess_sum <= k * OUTFLOW_FEE_EXCESS_PERMILLE / 1000);
    }
    // With G full, nothing above kf is paid.
    let mut g = k;
    assert_eq!(fee_outflow(10 * kb, &[], kb, af, k, &mut g).paid, kb);
}

/// SPEC-167 at the provisional values: with room under the gross cap a block is
/// paid in full up to 1,743 bundled transfers at `BASE_FEE` (581 within `kf`),
/// and a full block (4,345) is paid `kf + af` = 170,898,436 zatoshi.
#[test]
fn v_fee_pay_at_provisional_values() {
    let (k, _) = outflow_caps(RATCHET_C0);
    let kb = fee_budget_per_block(fee_budget(k));
    let af = fee_excess_per_block(k);
    let at = |n: u64| { let mut g = 0; fee_outflow(n * BASE_FEE, &[], kb, af, k, &mut g) };
    assert_eq!(at(1_743).over_budget, 0);
    assert!(at(1_744).over_budget > 0);
    assert_eq!(at(4_345).paid, 170_898_436);
    assert_eq!(kb + af, 170_898_436);
}

/// A-2 (SPEC-159): the wallet decides "dropped" from the chain it follows, never
/// from a mempool. The models' trace: a transfer anchored at a block that a
/// reorganisation replaced (same height, another hash) is dropped at once, even
/// while a node that does not apply the mempool rule still holds it.
#[test]
fn a2_wallet_judges_dropped_by_the_anchor_block_hash() {
    use yugen_ref::wallet::transfer_dropped;
    let (old, new) = ([1u8; 32], [2u8; 32]);
    let ha = 160u32;
    // Replaced anchor block: dropped, whatever any mempool shows (no mempool input).
    assert!(transfer_dropped(false, Some(&new), &old, ha, ha + 3));
    // Same anchor block (a reorganisation above it, or none): not dropped while unexpired.
    assert!(!transfer_dropped(false, Some(&old), &old, ha, ha + 3));
    assert!(!transfer_dropped(false, Some(&old), &old, ha, ha + ANCHOR_WINDOW - 1));
    // Expired: dropped.
    assert!(transfer_dropped(false, Some(&old), &old, ha, ha + ANCHOR_WINDOW));
    // On the chain: never dropped.
    assert!(!transfer_dropped(true, Some(&new), &old, ha, ha + 500));
    // The chain it follows is shorter than the anchor height: wait.
    assert!(!transfer_dropped(false, None, &old, ha, ha - 1));
}

/// A-1 (SPEC-160): the forging miner's window, in honest blocks: 95 for
/// everyone, 194 for a miner that can win a reorganisation of
/// `REORG_DEPTH_MAX`; the models' `Withhold` point (Wa 3, R 2) gives 4 against 2.
#[test]
fn a1_forgery_window_in_honest_blocks() {
    use yugen_ref::transfer::forgery_window_honest_blocks as fw;
    assert_eq!(fw(ANCHOR_WINDOW, 0), 95);
    assert_eq!(fw(ANCHOR_WINDOW, REORG_DEPTH_MAX), 194);
    assert_eq!(fw(ANCHOR_WINDOW, REORG_DEPTH_MAX + 1), 194);
    assert_eq!((fw(3, 2), fw(3, 0)), (4, 2));
}

/// R-1 (SPEC-163): a canary claim is valid only under the `BRANCH_ID` of its block, and
/// a record is cleared only at a network upgrade, which changes the identifier: every
/// claim held from before an upgrade is refused after it, a replay of a fired claim
/// included, and a stale claim can never freeze the pool beside a genuine claim of the
/// other system. The clear re-arms the canary for the replacing system. Without the rule
/// (the models' `ignore`) the stale claim pauses again or freezes.
#[test]
fn r1_upgrade_refuses_every_claim_held_from_before_it() {
    let (b0, b1) = (BRANCH_ID, BRANCH_ID + 1);
    for rule in [ReleaseRule::Branch, ReleaseRule::Unenforced] {
        let mut st = CanaryUpgrades::new(b0, 2, 1, rule);
        assert_eq!(st.claim(1, 0, 0, b0), Ok(CanaryEffect::Pause));
        assert_eq!(st.upgrade(2, b1, [true, false]), [true, false]);
        let fresh = st.branch;
        assert_eq!(st.claim(2, 1, 1, fresh), Ok(CanaryEffect::Pause));
        let replay = st.claim(2, 0, 0, b0);
        match rule {
            ReleaseRule::Branch => { assert_eq!(replay, Err(ClaimReject::Branch)); assert!(!st.frozen); }
            _ => { assert_eq!(replay, Ok(CanaryEffect::Freeze)); assert!(st.frozen); }
        }
    }
    // Every held claim, at every anchor and height, is refused after an upgrade under the rule.
    for clear in [[false, false], [true, false], [false, true], [true, true]] {
        for a in 0u32..40 {
            for h in a + 1..a + 40 {
                let mut st = CanaryUpgrades::new(b0, ANCHOR_WINDOW, PAUSE_BLOCKS, ReleaseRule::Branch);
                st.upgrade(1, b1, clear);
                for s in 0..2 {
                    assert!(st.claim(h + 1, s, a, b0).is_err());
                }
            }
        }
    }
    // The clear re-arms: a claim of the replacing system after the clear pauses again.
    let mut st = CanaryUpgrades::new(b0, ANCHOR_WINDOW, PAUSE_BLOCKS, ReleaseRule::Branch);
    assert!(st.claim(1_000, 0, 992, b0).is_ok());
    assert_eq!(st.claim(1_010, 0, 992, b0), Err(ClaimReject::AcceptedBefore));
    st.upgrade(1_100, b1, [true, false]);
    assert_eq!(st.claim(1_200, 0, 1_184, b1), Ok(CanaryEffect::Pause));
    assert_eq!(st.pause_end, 1_200 + PAUSE_BLOCKS + 1);
}

/// SPEC-164: re-arming at each clear keeps every unfired canary's claim payable from
/// the reserve, the upgrade funding at most `BOUNTY_AT_CLAIM` a re-armed canary.
#[test]
fn reserve_rearm_keeps_every_unfired_claim_payable() {
    let mut x = 0x1234_5678_9abc_def1u64;
    let mut next = || { x ^= x << 13; x ^= x >> 7; x ^= x << 17; x };
    for _ in 0..200 {
        let mut r = CanaryReserve::default();
        for _ in 0..40 {
            match next() % 4 {
                0 => { let _ = r.pay_claim(CANARY_CLAIM_MIN + next() % (BOUNTY_AT_CLAIM - CANARY_CLAIM_MIN + 1)); }
                1 if r.unfired < 4 => { let f = r.rearm(); assert!(f <= BOUNTY_AT_CLAIM); }
                2 => { r.pay_deferred(next()); }
                _ => { r.accrue(next() % 1_000_000_000); }
            }
            assert!(r.balance >= r.unfired as u64 * BOUNTY_AT_CLAIM);
        }
    }
}

/// A-3 (SPEC-165): a transfer the wallet waits on that is valid for the next block and
/// in no mempool is submitted again; the payment is made again only when every
/// transfer made for it is dropped.
#[test]
fn a3_wallet_resubmits_and_remakes_only_when_every_version_dropped() {
    use yugen_ref::wallet::{payment_remake, transfer_resubmit, Made};
    let (a, b) = ([0xaau8; 32], [0xbbu8; 32]);
    let ha = ACTIVATION_HEIGHT + 160;
    // The models' trace: evicted, then valid again; the node's mempool does not hold it.
    assert!(transfer_resubmit(false, Some(&a), &a, ha, ha + ANCHOR_WINDOW - 1, false));
    assert!(!transfer_resubmit(false, Some(&a), &a, ha, ha + ANCHOR_WINDOW - 1, true));
    assert!(!transfer_resubmit(false, Some(&a), &a, ha, ha + ANCHOR_WINDOW, false));
    assert!(!transfer_resubmit(false, Some(&b), &a, ha, ha + 3, false));
    assert!(!transfer_resubmit(false, None, &a, ha, ha - 1, false));
    assert!(!transfer_resubmit(true, Some(&a), &a, ha, ha + 3, false));
    let t1 = Made { on_chain: false, chain_hash_at_anchor: Some(&a), committed_block_hash: &a, anchor_height: ha };
    let t1x = Made { chain_hash_at_anchor: Some(&b), ..t1 };
    let t2 = Made { on_chain: false, chain_hash_at_anchor: Some(&b), committed_block_hash: &a, anchor_height: ha + 16 };
    assert!(!payment_remake(&[t1, t2], ha + 20));
    assert!(payment_remake(&[t1x, t2], ha + 20));
    assert!(!payment_remake(&[], ha + 20));
}

/// M-1 and M-2 (SPEC-170, SPEC-171): the maturity-doubling trigger reads what was counted
/// to `G` in the `OUTFLOW_WINDOW` blocks before the output's block, less the fee excess
/// counted in them; the output's own block is not read; a served queue entry is read at
/// its serving block. The models' M-1 trace: 0.4.2's reading doubles, 0.4.3's does not.
#[test]
fn m1_m2_maturity_trigger_reads_the_blocks_before_less_the_excess() {
    let bo = |counted, excess| BlockOutflow { counted, excess };
    // The models' trace (units: window 2, permille 50, M 1, B 56 at block 2).
    let bl = [bo(0, 0), bo(3, 2)];
    assert_eq!((trigger_outflow(&bl, 0, 2, 2), trigger_outflow_0_4_2(&bl, 0, 2, 2)), (1, 3));
    assert_eq!(maturity_blocks_with(trigger_outflow(&bl, 0, 2, 2), 56, 50, 1), 1);
    assert_eq!(maturity_blocks_with(trigger_outflow_0_4_2(&bl, 0, 2, 2), 56, 50, 1), 2);
    // Boundaries: a block's outflow is read by the next OUTFLOW_WINDOW blocks, not by itself.
    let mut bl = vec![bo(0, 0); 1_300];
    bl[10] = bo(7, 0);
    assert_eq!(trigger_outflow(&bl, 0, 10, OUTFLOW_WINDOW), 0);
    assert_eq!(trigger_outflow_own_block(&bl, 0, 10, OUTFLOW_WINDOW), 7);
    assert_eq!(trigger_outflow(&bl, 0, 11, OUTFLOW_WINDOW), 7);
    assert_eq!(trigger_outflow(&bl, 0, 10 + OUTFLOW_WINDOW, OUTFLOW_WINDOW), 7);
    assert_eq!(trigger_outflow(&bl, 0, 11 + OUTFLOW_WINDOW, OUTFLOW_WINDOW), 0);
    // The excess alone never reaches the trigger; withdrawals still do.
    let full: Vec<BlockOutflow> = (0..OUTFLOW_WINDOW).map(|_| bo(113_932_291, 113_932_291)).collect();
    assert_eq!(trigger_outflow(&full, 0, OUTFLOW_WINDOW, OUTFLOW_WINDOW), 0);
    assert_eq!(maturity_blocks(trigger_outflow_0_4_2(&full, 0, OUTFLOW_WINDOW, OUTFLOW_WINDOW) as u64, 1_599_456_000_000), 2 * EXIT_MATURITY);
    assert_eq!(maturity_blocks(trigger_outflow(&full, 0, OUTFLOW_WINDOW, OUTFLOW_WINDOW) as u64, 1_599_456_000_000), EXIT_MATURITY);
}

/// V-4 (SPEC-174): the anchor-height floor alone (no change of `BRANCH_ID`) lets a claim
/// held from before the upgrade fire, so it is not sufficient; the rule of SPEC-163 refuses it.
#[test]
fn v4_anchor_floor_alone_lets_held_claims_fire() {
    let (b0, b1) = (BRANCH_ID, BRANCH_ID + 1);
    let mut st = CanaryUpgrades::new(b0, 2, 1, ReleaseRule::AnchorFloor);
    assert_eq!(st.claim(1, 0, 0, b0), Ok(CanaryEffect::Pause));
    st.upgrade(2, b1, [true, false]);
    assert_eq!(st.branch, b0);
    assert_eq!(st.claim(3, 1, 2, b0), Ok(CanaryEffect::Pause));
    assert_eq!(st.claim(3, 0, 2, b0), Ok(CanaryEffect::Freeze));
    let mut st = CanaryUpgrades::new(b0, 2, 1, ReleaseRule::Branch);
    assert_eq!(st.claim(1, 0, 0, b0), Ok(CanaryEffect::Pause));
    st.upgrade(2, b1, [true, false]);
    assert_eq!(st.claim(3, 0, 2, b0), Err(ClaimReject::Branch));
}

/// A-4 (SPEC-173): re-making is judged transfer by transfer; a transfer of the payment on
/// the chain does not hold back another that was dropped.
#[test]
fn a4_remake_judged_transfer_by_transfer() {
    use yugen_ref::wallet::{payment_remake, transfers_to_remake, Made};
    let (a, b) = ([0xaau8; 32], [0xbbu8; 32]);
    let (x, y) = ([1u8; 32], [2u8; 32]);
    let ha = ACTIVATION_HEIGHT + 160;
    let on = Made { on_chain: true, chain_hash_at_anchor: Some(&a), committed_block_hash: &a, anchor_height: ha };
    let dropped = Made { on_chain: false, chain_hash_at_anchor: Some(&b), committed_block_hash: &a, anchor_height: ha };
    let waiting = Made { on_chain: false, chain_hash_at_anchor: Some(&a), committed_block_hash: &a, anchor_height: ha };
    assert_eq!(transfers_to_remake(&[(x, on), (y, dropped)], ha + 20), vec![y]);
    assert!(!payment_remake(&[on, dropped], ha + 20));
    assert_eq!(transfers_to_remake(&[(x, on), (y, waiting), (y, dropped)], ha + 20), Vec::<B32>::new());
    assert_eq!(transfers_to_remake(&[(x, dropped), (y, dropped)], ha + 20), vec![x, y]);
}

/// 0.5.1 (SPEC-209): HF-1, the integer pay per proof is normative (131,999, not the rational 132,000).
#[test]
fn provers_pay_hf1() {
    use yugen_ref::safety::bundle_pay;
    let pq = |t: u8| [&[0x20u8][..], &[t; 32], &[0x52, 0xc2]].concat();
    let tree = Node::Merge {
        kids: vec![Node::Sub { count: 2, recs: vec![pq(1), pq(2), pq(3)] }, Node::Sub { count: 3, recs: vec![pq(4), pq(5), pq(6), pq(7)] }],
        recs: vec![pq(8), pq(9), pq(10)],
    };
    let f = |c: u8| Some((BASE_FEE << c, BASE_FEE << c));
    let r = bundle_pay(&tree, &[f(1), f(1), f(0), f(1), f(3)]);
    assert_eq!((r.pot, r.u_total), (900_000, 5_734_399_999_998));
    assert_eq!(r.records.len(), 10);
    assert_eq!((r.records[7].pay, r.records[8].pay), (131_999, 131_999));
    assert_eq!(r.records.iter().map(|x| x.pay).sum::<u64>(), 899_995);
    // A merge of one child has no record list; with a record it does not decode.
    let s = |c: u8, t: u8| Node::sub(c, pq(t));
    let one = Node::merge(vec![s(1, 4)]);
    assert_eq!(bundle_pay(&one, &[f(0)]).records.len(), 3);
    let bad = Node::Merge { kids: vec![s(1, 4)], recs: vec![pq(5)] };
    assert!(decode_tree(&encode_tree(&bad)).is_err());
}

/// 0.5.1 (SPEC-207, SPEC-208): the record list has 3 slots for 1 or 2 inputs and 4 for 3 or 4;
/// a slot's cell is zero when unclaimed or absent; `attr` binds each slot in its position.
#[test]
fn record_slots_and_cells() {
    use yugen_ref::bundle::{node_attr, node_cells, rec_cell, record_slots, slot_of};
    let pq = |t: u8| [&[0x20u8][..], &[t; 32], &[0x52, 0xc2]].concat();
    assert_eq!((1..=4).map(record_slots).collect::<Vec<_>>(), vec![3, 3, 4, 4]);
    assert_eq!((0..3).map(|i| slot_of(i, 3)).collect::<Vec<_>>(), vec![0, 1, 3]);
    assert_eq!((0..4).map(|i| slot_of(i, 4)).collect::<Vec<_>>(), vec![0, 1, 2, 3]);
    assert_eq!(rec_cell(&[]), [0u8; 32]);
    let n2 = Node::Sub { count: 2, recs: vec![pq(1), vec![], pq(3)] };
    assert_eq!(node_cells(&n2), [rec_cell(&pq(1)), [0; 32], [0; 32], rec_cell(&pq(3))]);
    // The same scripts in other slots, and a 4-slot node with the same three, give other cells.
    let moved = Node::Sub { count: 2, recs: vec![pq(3), vec![], pq(1)] };
    let n3 = Node::Sub { count: 3, recs: vec![pq(1), vec![], vec![], pq(3)] };
    assert_ne!(node_attr(&n2), node_attr(&moved));
    assert_eq!(node_cells(&n2), node_cells(&n3));
    // A merge of one has four zero cells, as an unclaimed node has.
    assert_eq!(node_attr(&Node::merge(vec![n2.clone()])), node_attr(&Node::sub(4, vec![])));
    // Every tree round-trips with its lists; the weights are per slot and kind.
    for t in [n2.clone(), n3.clone(), Node::Merge { kids: vec![n2.clone(), n3.clone(), n2.clone()], recs: vec![pq(4), pq(5), vec![], pq(6)] }] {
        assert_eq!(decode_tree(&encode_tree(&t)), Ok(t.clone()));
    }
    assert_eq!((0..4).map(|s| n3.work(s)).collect::<Vec<_>>(), vec![13, 35, 35, 37]);
    let m = Node::merge(vec![n2.clone(), n2]);
    assert_eq!([0u8, 1, 3].map(|s| m.work(s)), [9, 41, 41]);
}

/// 0.5.1 (SPEC-213): the payee table lists each claimed script once in first-use order; a
/// record is a 2-byte index; the record cells bind the script bytes, so a subtree placed in
/// another bundle (other indices, another table) keeps its digest.
#[test]
fn payee_table_and_reindexing() {
    use yugen_ref::bundle::{encode_tree_with, node_digest};
    let pq = |t: u8| [&[0x20u8][..], &[t; 32], &[0x52, 0xc2]].concat();
    let a = Node::Sub { count: 3, recs: vec![pq(1), pq(2), vec![], pq(1)] };
    let b = Node::Sub { count: 2, recs: vec![pq(3), pq(2), pq(4)] };
    let t = Node::Merge { kids: vec![a.clone(), b.clone()], recs: vec![pq(4), vec![], pq(5)] };
    assert_eq!(t.payees(), vec![pq(4), pq(5), pq(1), pq(2), pq(3)]);
    let enc = encode_tree(&t);
    // 2 + 5 entries of 36, then nodes of 2 + 2 bytes a record.
    assert_eq!(enc.len(), 2 + 5 * 36 + (2 + 6) + (2 + 8) + (2 + 6));
    assert_eq!(decode_tree(&enc), Ok(t.clone()));
    // Alone, `a` has the table [1, 2] and indices 1, 2, 0, 1; under the merge 3, 4, 0, 3: one digest.
    let lp = [[7u8; 32]; 5];
    assert_eq!(encode_tree(&a)[2 + 2 * 36 + 2..], [1, 0, 2, 0, 0, 0, 1, 0]);
    let (da, _) = node_digest(&a, &lp, 0);
    let (dt, _) = node_digest(&Node::Merge { kids: vec![a.clone(), b.clone()], recs: vec![vec![]; 3] }, &lp, 0);
    let (dt2, _) = node_digest(&Node::Merge { kids: vec![a.clone(), Node::sub(2, vec![])], recs: vec![vec![]; 3] }, &lp, 0);
    assert_ne!(dt, dt2);
    assert_eq!(node_digest(&a, &lp[..3], 0).0, da);
    // No other table decodes to the same tree: another order, a spare entry, a repeat.
    let perm = vec![pq(5), pq(4), pq(1), pq(2), pq(3)];
    assert_eq!(decode_tree(&encode_tree_with(&t, &perm)), Err(BundleError::PayeeOrder));
    let spare = [t.payees(), vec![pq(9)]].concat();
    assert_eq!(decode_tree(&encode_tree_with(&t, &spare)), Err(BundleError::PayeeOrder));
    let twice = [vec![pq(4)], t.payees()].concat();
    assert_eq!(decode_tree(&encode_tree_with(&t, &twice)), Err(BundleError::PayeeDuplicate));
    // Re-pointing an index to another payee is another tree with another statement.
    let mut moved = enc.clone();
    let at = 2 + 5 * 36 + 2;
    assert_eq!(moved[at..at + 2], [1, 0]);
    moved[at + 4] = 1; // the merge's Top record: payee 2 -> payee 1
    let other = decode_tree(&moved);
    assert_eq!(other, Err(BundleError::PayeeOrder)); // payee 2 is now unused
}

/// 0.5.0 (SPEC-203): exactly P2SH, P2PKH and TX_PQPKH.
#[test]
fn payout_templates() {
    use yugen_ref::bundle::payout_template_ok;
    let p2sh = [&[0xa9u8, 0x14][..], &[1; 20], &[0x87]].concat();
    let p2pkh = [&[0x76u8, 0xa9, 0x14][..], &[1; 20], &[0x88, 0xac]].concat();
    let pq = |op: u8| [&[0x20u8][..], &[1; 32], &[op, 0xc2]].concat();
    for (s, ok) in [(vec![], true), (p2sh.clone(), true), (p2pkh.clone(), true), (pq(0x51), true), (pq(0x52), true), (pq(0x53), false), (vec![0x51], false), (p2pkh[..24].to_vec(), false)] {
        assert_eq!(payout_template_ok(&s), ok, "{s:02x?}");
    }
}

/// 0.5.0 (SPEC-204): the record run is the last r outputs; the head is free.
#[test]
fn coinbase_run_is_the_tail() {
    use yugen_ref::safety::{check_coinbase, CoinbaseError};
    let run = vec![(vec![1u8], 5u64), (vec![2u8], 7)];
    let head = vec![(9u64, vec![1u8]), (3, vec![8u8])];
    let ok = [head.clone(), vec![(5, vec![1u8]), (7, vec![2u8])]].concat();
    assert_eq!(check_coinbase(&ok, &run), Ok(()));
    assert_eq!(check_coinbase(&ok[..3], &run), Err(CoinbaseError::RecordOutput(0)));
    assert_eq!(check_coinbase(&ok[3..], &run), Err(CoinbaseError::RecordsMissing));
    assert_eq!(check_coinbase(&[ok.clone(), vec![(0, vec![3u8])]].concat(), &run), Err(CoinbaseError::RecordOutput(0)));
    assert_eq!(check_coinbase(&head, &[]), Ok(()));
    // 0.5.1 (SPEC-211): at most RECORD_RUN_MAX entries.
    let long: Vec<(Vec<u8>, u64)> = (0..RECORD_RUN_MAX as u32 + 1).map(|i| (i.to_le_bytes().to_vec(), 1)).collect();
    let outs: Vec<(u64, Vec<u8>)> = long.iter().map(|(s, v)| (*v, s.clone())).collect();
    assert_eq!(check_coinbase(&outs, &long), Err(CoinbaseError::RecordsTooMany));
    assert_eq!(check_coinbase(&outs[..RECORD_RUN_MAX], &long[..RECORD_RUN_MAX]), Ok(()));
}

// ------------------------------------------------- 0.5.4: envelope and VB records

/// §15.1 since 0.5.4: the bundle's expiry is fixed by its first (lowest) table
/// entry, the same at every height at which the bundle can be mined, and the
/// last height at which every entry resolves.
#[test]
fn bundle_expiry_is_the_first_entry_at_every_valid_height() {
    let (b, _) = sample();
    let ha = bundle_anchor_height(b, H_BLOCK).unwrap();
    let e = Envelope { vin: 0, vout: 0, shielded: false, lock_time: 0, expiry_height: ha + ANCHOR_WINDOW };
    for h in H_BLOCK..=ha + ANCHOR_WINDOW {
        assert_eq!(bundle_anchor_height(b, h), Some(ha), "h {h}");
        assert_eq!(check_bundle_envelope(b, h, &e), Ok(()), "h {h}");
        assert!(bundle_views(b, BRANCH_ID, NET_MAIN, h, 0).is_ok(), "every entry resolves at {h}");
    }
    let h = ha + ANCHOR_WINDOW + 1;
    assert_eq!(check_bundle_envelope(b, h, &e), Err(EnvelopeError::Anchor));
    assert!(bundle_views(b, BRANCH_ID, NET_MAIN, h, 0).is_err());
    for bad in [Envelope { vout: 1, ..e }, Envelope { lock_time: 1, ..e }, Envelope { expiry_height: e.expiry_height + 16, ..e }, Envelope { shielded: true, ..e }] {
        assert!(check_bundle_envelope(b, H_BLOCK, &bad).is_err(), "{bad:?}");
    }
}

/// §15.5 since 0.5.4: outputs are indexed across records in list order, and
/// every value is the record's own.
#[test]
fn record_outputs_follow_the_list_order() {
    let (b, _) = sample();
    let outs = record_outputs(b);
    assert_eq!(outs.iter().map(|o| o.1).collect::<Vec<_>>(), (0..outs.len() as u32).collect::<Vec<_>>());
    for (i, r) in b.records.iter().enumerate() {
        let n = r.vout.as_ref().map_or(0, |v| parse_vout(v).unwrap().len());
        assert_eq!(outs.iter().filter(|o| o.0 == i).count(), n);
        if r.transfer.value_balance > 0 {
            assert_eq!(outs.iter().filter(|o| o.0 == i).map(|o| o.2).sum::<u64>(), r.transfer.value_balance as u64);
        }
    }
}

proptest! {
    #![proptest_config(cfg(256))]
    /// §15.1 since 0.5.4: a compact size in a VB record in any longer form is refused.
    #[test]
    fn vb_compact_sizes_only_in_shortest_form(which in 0usize..2) {
        let (b, _) = sample();
        let mut x = b.clone();
        let v = x.records[which].vout.as_mut().unwrap();
        let n = v[0];
        v.splice(0..1, [0xfd, n, 0]);
        prop_assert_eq!(Bundle::decode(&x.encode()), Err(BundleError::Vout));
    }
}
