//! Property tests of the bundle (§15), fees and weight (§16) and the consensus
//! safety rules (§13.3; since 0.6.0 the pool cap schedule, the turnstile and the
//! running debit, with the withdrawn rules' tests gone). Each test that models an
//! interaction of two rules names both.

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
        let mut t = TView { nf: [nf(a), nf((a + d) % 10)], fee: BASE_FEE << class, class_fee: BASE_FEE << class, vb_in: 0, vb_out: 0, vin: vec![], vout: vec![], vout_scripts: vec![] };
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
    (prop::collection::btree_set(0u8..10, 0..4), prop::collection::vec(0u8..3, 6), 0u64..2_000).prop_map(|(spent, utx, bal)| {
        let mut p = Pool { balance: bal * G, commitments: 7, ..Pool::default() };
        p.nullifiers = spent.into_iter().map(nf).collect();
        for (i, state) in utx.into_iter().enumerate() {
            // 0: absent, 1: spendable, 2: not yet spendable.
            if state > 0 {
                p.utxos.insert(op(i as u8), Utxo::plain((i as u64 + 1) * 10 * G, if state == 1 { 0 } else { 9_999 }));
            }
        }
        p
    })
}

fn env() -> Env {
    Env { h: 5_000, cap: 1_500 * G }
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
fn shape(p: &Pool) -> (BTreeSet<B32>, u64, u64, u128, usize) {
    (p.nullifiers.clone(), p.commitments, p.balance, total_utxo(p), p.utxos.len())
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
                    if matches!(c.verdicts[i], Verdict::Applied) {
                        prop_assert!(t.nf.iter().all(|x| p.nullifiers.contains(x)));
                        prop_assert!(t.vin.iter().all(|x| !p.utxos.contains_key(&x.prevout)));
                        prop_assert!(outs.iter().all(|o| p.utxos.contains_key(o)));
                    } else {
                        // A skipped transfer adds nothing: no output, and no input of its own is spent
                        // (an input may still be gone because an applied transfer spent it).
                        prop_assert!(outs.iter().all(|o| !p.utxos.contains_key(o)));
                        for x in &t.vin {
                            let by_other = ts.iter().enumerate().any(|(k, o)| k != i && matches!(c.verdicts[k], Verdict::Applied) && o.vin.iter().any(|y| y.prevout == x.prevout));
                            prop_assert!(by_other || p.utxos.get(&x.prevout) == pool.utxos.get(&x.prevout));
                        }
                    }
                }
                // Nullifiers added are exactly those of applied transfers.
                let added: BTreeSet<B32> = p.nullifiers.difference(&pool.nullifiers).cloned().collect();
                prop_assert_eq!(&added, &c.undo.nullifiers.iter().cloned().collect::<BTreeSet<_>>());
                prop_assert_eq!(p.commitments, pool.commitments + 2 * c.undo.applied.len() as u64);
                // Skip rule x pool cap (S3): a bundle never takes a pool under the cap over it.
                prop_assert!(pool.balance > e.cap || p.balance <= e.cap);
                // Free movement (0.6.0): every output is spendable at once, and a skipped
                // transfer's fee is not among the fees.
                prop_assert!(c.undo.created.iter().all(|o| p.utxos[o].spendable_from == e.h));
                prop_assert_eq!(c.skipped_fees, ts.iter().enumerate().filter(|(i, _)| !c.undo.applied.contains(i)).map(|(_, t)| t.fee).sum::<u64>());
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
                prop_assert_eq!(r.is_ok(), matches!(c.verdicts[i], Verdict::Applied));
                if let Ok(s) = r {
                    prop_assert_eq!(Verdict::Applied, s.verdicts[0]);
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
// Block-level rules since 0.6.0 (free movement): leaf transfers and bundles in
// block order, the running debit, the cap, undo of every block.

mod blocks {
    use super::*;
    use yugen_ref::block::*;

    #[derive(Clone, Debug)]
    enum Op {
        Withdraw(u64),
        Deposit(u64),
        BundledDeposit(u64),
    }

    const CAP: u64 = 1_000_000_000_000;

    fn arb_block() -> impl Strategy<Value = (u32, Vec<Op>, bool)> {
        let op = prop_oneof![
            4 => (1u64..CAP).prop_map(Op::Withdraw),
            3 => (1u64..CAP).prop_map(Op::Deposit),
            2 => (1u64..CAP).prop_map(Op::BundledDeposit),
        ];
        (1u32..1_500, prop::collection::vec(op, 0..4), any::<bool>())
    }

    /// Transparent value plus the pool balance plus the fees taken.
    fn value(c: &Chain, fees: u64) -> u128 {
        c.pool.utxos.values().map(|u| u.value as u128).sum::<u128>() + c.pool.balance as u128 + fees as u128
    }

    proptest! {
        #![proptest_config(cfg(256))]
        /// Conservation, a pool balance within [0, cap], the balance falling by exactly the
        /// block's running debit, a withdrawal of any amount the pool holds applied, and
        /// disconnect restoring the exact state.
        #[test]
        fn block_rules(b0 in 0u64..=CAP, blocks in prop::collection::vec(arb_block(), 1..8)) {
            let mut start = Chain { pool: Pool { balance: b0, commitments: 10, ..Pool::default() } };
            // One coin per possible deposit, funded outside the pool.
            for i in 0..32u32 { start.pool.utxos.insert(Outpoint { txid: b32("p-coin", i), index: 0 }, Utxo::plain(CAP, 0)); }
            let mut c = start.clone();
            let mut h = 5_000u32;
            let (mut fees, mut n, mut coin) = (0u64, 0u32, 0u32);
            let mut undos: Vec<(BlockUndo, u64)> = Vec::new();
            let total = value(&c, 0);
            for (dh, ops, back) in blocks {
                h += dh;
                let be = BlockEnv { h, cap: CAP };
                let mut items = Vec::new();
                let mut lone = None;
                for op in &ops {
                    n += 1;
                    let nf = [b32("p-nf", 2 * n), b32("p-nf", 2 * n + 1)];
                    let dep = |a: u64, coin: &mut u32| { *coin += 1; TView { nf, fee: BASE_FEE, class_fee: BASE_FEE, vb_in: a, vb_out: 0, vin: vec![InView { prevout: Outpoint { txid: b32("p-coin", (*coin - 1) % 32), index: 0 }, sig_ok: true }], vout: vec![CAP - a], vout_scripts: vec![] } };
                    items.push(match op {
                        Op::Withdraw(a) => { if ops.len() == 1 { lone = Some(*a); } Item::Leaf { txid: b32("p-leaf", n), transfer: TView { nf, fee: BASE_FEE, class_fee: BASE_FEE, vb_in: 0, vb_out: *a, vin: vec![], vout: vec![*a], vout_scripts: vec![] } } }
                        Op::Deposit(a) => Item::Leaf { txid: b32("p-leaf", n), transfer: dep(*a, &mut coin) },
                        Op::BundledDeposit(a) => Item::Bundle(BView { txid: b32("p-bundle", n), tree: Node::sub(2, vec![]), transfers: vec![TView { nf: [b32("p-nf-x", 2 * n), b32("p-nf-x", 2 * n + 1)], fee: BASE_FEE, class_fee: BASE_FEE, vb_in: 0, vb_out: 0, vin: vec![], vout: vec![], vout_scripts: vec![] }, dep(*a, &mut coin)] }),
                    });
                }
                let before = c.clone();
                match connect_block(&mut c, &be, &items) {
                    Ok((u, r)) => {
                        fees += r.fees;
                        prop_assert_eq!(value(&c, fees), total);
                        prop_assert_eq!(before.pool.balance as i128 - r.debit as i128, c.pool.balance as i128);
                        prop_assert!(c.pool.balance <= CAP);
                        if back {
                            let mut d = c.clone();
                            disconnect_block(&mut d, &u);
                            prop_assert_eq!(&d, &before);
                        }
                        undos.push((u, r.fees));
                    }
                    Err(_) => {
                        prop_assert_eq!(&c, &before);
                        // Free movement: a lone withdrawal the pool can pay with its fee is never refused.
                        if let Some(a) = lone { prop_assert!(a as u128 + BASE_FEE as u128 > before.pool.balance as u128); }
                    }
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

/// §13.3.6 since 0.6.0 (SPEC-227): a schedule is well formed exactly when the five
/// conditions hold, and `cap(h)` is the last entry at or below `h`.
#[test]
fn cap_schedule_well_formed_and_lookup() {
    assert_eq!(CapSchedule::at_activation().entries(), &[(0, POOL_CAP_AT_ACTIVATION)]);
    // §13.3.2 since 0.6.0 (SPEC-231): B = 0 at activation, with cm* as leaf 0.
    assert_eq!((Pool::at_activation().balance, Pool::at_activation().commitments), (0, 1));
    assert_eq!(POOL_CAP_AT_ACTIVATION, 100_000_000_000_000);
    assert_eq!(CapSchedule::at_activation().cap(0), 1_000_000 * 100_000_000);
    assert_eq!(CapSchedule::at_activation().cap(u32::MAX), 1_000_000 * 100_000_000);
    let s = CapSchedule::new(&[(0, 5), (10, 5), (20, MAX_MONEY)]).unwrap();
    assert_eq!([s.cap(0), s.cap(9), s.cap(10), s.cap(19), s.cap(20), s.cap(21)], [5, 5, 5, 5, MAX_MONEY, MAX_MONEY]);
    assert_eq!(CapSchedule::new(&[]), Err(ScheduleError::Empty));
    assert_eq!(CapSchedule::new(&[(1, 5)]), Err(ScheduleError::FirstHeight));
    assert_eq!(CapSchedule::new(&[(0, 5), (0, 6)]), Err(ScheduleError::Height(1)));
    assert_eq!(CapSchedule::new(&[(0, 5), (9, 6), (8, 7)]), Err(ScheduleError::Height(2)));
    assert_eq!(CapSchedule::new(&[(0, 5), (9, 4)]), Err(ScheduleError::CapFalls(1)));
    assert_eq!(CapSchedule::new(&[(0, MAX_MONEY + 1)]), Err(ScheduleError::CapRange(0)));
}

proptest! {
    #![proptest_config(cfg(400))]

    /// §13.3.6: any list is accepted exactly when it meets the five conditions; an
    /// accepted schedule's lookup is monotone in the height and is the brute-force scan.
    #[test]
    fn cap_schedule_matches_its_definition(raw in prop::collection::vec((0u32..40, 0u64..=MAX_MONEY + 2), 0..6), sorted in any::<bool>(), h in 0u32..60) {
        let mut e = raw.clone();
        if sorted { e.sort(); if let Some(x) = e.first_mut() { x.0 = 0; } }
        let ok = !e.is_empty() && e[0].0 == 0 && e.windows(2).all(|w| w[0].0 < w[1].0 && w[0].1 <= w[1].1) && e.iter().all(|x| x.1 <= MAX_MONEY);
        match CapSchedule::new(&e) {
            Ok(s) => {
                prop_assert!(ok);
                let want = e.iter().filter(|x| x.0 <= h).last().unwrap().1;
                prop_assert_eq!(s.cap(h), want);
                prop_assert!(s.cap(h) <= s.cap(h + 1));
            }
            Err(_) => prop_assert!(!ok),
        }
    }

    /// §13.3.2 rule DR and the turnstile (SPEC-228): over any transfers within the money
    /// range and any cap, B stays in [0, MAX_MONEY], D in [-MAX_MONEY, MAX_MONEY], B_0 - D is
    /// B, the rule DR never refuses what the turnstile accepts, a withdrawal is never refused
    /// or skipped by the cap, and B never passes a cap it started under.
    #[test]
    fn pool_steps_stay_in_range(b0 in 0u64..=MAX_MONEY, cap in 0u64..=MAX_MONEY, ts in prop::collection::vec((any::<bool>(), 0u8..3, 0u64..=MAX_MONEY, 0u64..1_048_576), 0..8), near in any::<bool>()) {
        let ts: Vec<PoolTransfer> = ts.into_iter().map(|(leaf, kind, v, fee)| {
            let v = if near { v % 4_000_000 } else { v };
            PoolTransfer { leaf, vb_in: if kind == 1 { v } else { 0 }, vb_out: if kind == 2 { v } else { 0 }, fee }
        }).collect();
        let (mut b, mut d) = (b0, 0i64);
        for t in &ts {
            let debit = transfer_debit(t.vb_in, t.vb_out, t.fee);
            let after = b as i128 - debit;
            let step = pool_step(b, d, debit, t.vb_in > t.vb_out, cap, t.leaf);
            match step {
                PoolStep::Applied { balance, debit: run } => {
                    prop_assert!(balance <= MAX_MONEY && run.unsigned_abs() <= MAX_MONEY);
                    prop_assert_eq!(b0 as i128 - run as i128, balance as i128);
                    prop_assert!(t.vb_in <= t.vb_out || balance <= cap);
                    b = balance;
                    d = run;
                }
                PoolStep::SkipCap => prop_assert!(!t.leaf && t.vb_in > t.vb_out && after > cap as i128),
                PoolStep::ValueCap => { prop_assert!(t.leaf && t.vb_in > t.vb_out && after > cap as i128 && after <= MAX_MONEY as i128); break; }
                // The turnstile alone decides: DR adds no refusal.
                PoolStep::Turnstile => { prop_assert!(after < 0 || after > MAX_MONEY as i128); break; }
            }
        }
        let r = pool_block(cap, b0, &ts);
        if r.invalid.is_none() { prop_assert_eq!((r.balance, r.debit), (b, d)); prop_assert!(b0 > cap || r.balance <= cap); }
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

/// Rule B1b (§15.6, SPEC-234): a bundle's txid in the same block or in the 95
/// blocks before it makes the block invalid; a leaf's txid is not this rule's.
#[test]
fn b1b_bundle_mined_once() {
    use std::collections::BTreeMap;
    use yugen_ref::block::bundle_once;
    let t = |n: u32| b32("b1b", n);
    let h = 5_000u32;
    let none = BTreeMap::new();
    assert_eq!(BUNDLE_ONCE_WINDOW, 95);
    assert_eq!(bundle_once(h, &[(t(0), false), (t(1), true), (t(2), true)], &none), Ok(()));
    assert_eq!(bundle_once(h, &[(t(0), false), (t(1), true), (t(1), true)], &none), Err(2));
    assert_eq!(bundle_once(h, &[(t(0), false), (t(1), false), (t(1), true)], &none), Err(2));
    assert_eq!(bundle_once(h, &[(t(0), false), (t(1), false), (t(1), false)], &none), Ok(()));
    assert_eq!(bundle_once(h, &[(t(0), false), (t(1), true), (t(1), false)], &none), Ok(()));
    for (back, dup) in [(1u32, true), (50, true), (95, true), (96, false), (500, false)] {
        let chain: BTreeMap<u32, Vec<B32>> = [(h - back, vec![t(1)])].into_iter().collect();
        let r = bundle_once(h, &[(t(0), false), (t(2), true), (t(1), true)], &chain);
        assert_eq!(r, if dup { Err(2) } else { Ok(()) }, "copy {back} blocks earlier");
    }
    // A block at the chain's height or above it is not read.
    let chain: BTreeMap<u32, Vec<B32>> = [(h, vec![t(1)]), (h + 1, vec![t(1)])].into_iter().collect();
    assert_eq!(bundle_once(h, &[(t(0), false), (t(1), true)], &chain), Ok(()));
    // The window clipped at height 0.
    let chain: BTreeMap<u32, Vec<B32>> = [(0, vec![t(1)])].into_iter().collect();
    assert_eq!(bundle_once(40, &[(t(0), false), (t(1), true)], &chain), Err(1));
    assert_eq!(bundle_once(0, &[(t(0), false), (t(1), true)], &chain), Ok(()));
}

/// SPEC-235 (§15.6 S2 as ycashd decides it): a provably unspendable output is
/// never created, a record output included, so a deposit naming it is skipped; a
/// coinbase coin and a coin of the same block are skipped in a bundle (a leaf spends
/// both); a coin of another script kind fails an applied deposit, never a skipped one.
#[test]
fn s2_unspendable_coinbase_same_block_and_coin_kind() {
    assert!(script_unspendable(&[0x6a]) && script_unspendable(&[0x6a, 0x01, 0x00]) && script_unspendable(&vec![0x51; MAX_SCRIPT_SIZE + 1]));
    assert!(!script_unspendable(&[]) && !script_unspendable(&vec![0x51; MAX_SCRIPT_SIZE]) && !script_unspendable(&[0x51, 0x6a]));
    let g = 1_000_000_000u64;
    let env = Env { h: 5_000, cap: 1_000 * g };
    let nfv = |n: u32| b32("s2t-nf", n);
    let t0 = |a: u32| TView { nf: [nfv(a), nfv(a + 1)], fee: BASE_FEE, class_fee: BASE_FEE, vb_in: 0, vb_out: 0, vin: vec![], vout: vec![], vout_scripts: vec![] };
    let o = |n: u32| Outpoint { txid: b32("s2t-coin", n), index: 0 };
    let dep = |a: u32, c: u32, v: u64| TView { vb_in: v, vin: vec![InView { prevout: o(c), sig_ok: true }], ..t0(a) };
    // A withdrawal whose outputs are OP_RETURN, 10,001 bytes, 10,000 bytes and P2PKH: two are created.
    let p2pkh = [&[0x76u8, 0xa9, 0x14][..], &[7u8; 20][..], &[0x88, 0xac]].concat();
    let mut pool = Pool { balance: 100 * g, ..Pool::default() };
    let w = TView { vb_out: 4 * g, vout: vec![g; 4], vout_scripts: vec![vec![0x6a], vec![0x51; MAX_SCRIPT_SIZE + 1], vec![0x51; MAX_SCRIPT_SIZE], p2pkh], ..t0(10) };
    let txid = b32("s2t-w", 0);
    let c = connect_bundle(&mut pool, &Env { h: 4_999, ..env }, &BView { txid, tree: Node::sub(1, vec![]), transfers: vec![w] }).unwrap();
    assert_eq!(c.undo.created.iter().map(|x| x.index).collect::<Vec<_>>(), vec![2, 3]);
    assert!(!pool.utxos[&Outpoint { txid, index: 2 }].deposit_ok && pool.utxos[&Outpoint { txid, index: 3 }].deposit_ok);
    let at = |i: u32| TView { vb_in: g, vin: vec![InView { prevout: Outpoint { txid, index: i }, sig_ok: true }], ..t0(20 + 2 * i) };
    let run = |pool: &Pool, ts: Vec<TView>| connect_bundle(&mut pool.clone(), &env, &BView { txid: b32("s2t-b", 0), tree: Node::sub(ts.len() as u8, vec![]), transfers: ts }).map(|c| c.verdicts);
    assert_eq!(run(&pool, vec![at(0), at(1), at(3)]), Ok(vec![Verdict::SkipInput, Verdict::SkipInput, Verdict::Applied]));
    assert_eq!(run(&pool, vec![at(3), at(2)]), Err(Invalid::DepositCoin(1)));
    // Coinbase (mature, immature), the same block, P2SH.
    let mut p = Pool { balance: 100 * g, ..Pool::default() };
    p.utxos.insert(o(1), Utxo { coinbase: true, ..Utxo::plain(g, 0) });
    p.utxos.insert(o(2), Utxo { coinbase: true, ..Utxo::plain(g, 5_001) });
    p.utxos.insert(o(3), Utxo { height: Some(5_000), ..Utxo::plain(g, 5_000) });
    p.utxos.insert(o(4), Utxo { deposit_ok: false, ..Utxo::plain(g, 0) });
    p.utxos.insert(o(5), Utxo { deposit_ok: false, ..Utxo::plain(2_000 * g, 0) });
    assert_eq!(run(&p, vec![dep(0, 1, g), dep(2, 2, g), dep(4, 3, g), t0(6)]), Ok(vec![Verdict::SkipInput, Verdict::SkipInput, Verdict::SkipInput, Verdict::Applied]));
    assert_eq!(run(&p, vec![t0(6), dep(0, 4, g)]), Err(Invalid::DepositCoin(1)));
    assert_eq!(run(&p, vec![dep(0, 5, 2_000 * g), t0(6)]), Ok(vec![Verdict::SkipCap, Verdict::Applied]));
    // A leaf spends a mature coinbase coin and a coin of the same block like any transaction.
    for c in [1, 3] {
        assert!(connect_leaf(&mut p.clone(), &env, b32("s2t-leaf", c), &TView { fee: BASE_FEE + LEAF_PROOF_FEE, ..dep(30, c, g) }).is_ok());
    }
}

/// The Merkle-mutation guard before rule B1b (§15.6, "Mined once"; CVE-2012-2459):
/// `[cb, X, T, T]` has the root of `[cb, X, T]` and `[cb, T, T, T]` that of `[cb, T, T]`;
/// the guard (every pair at every level, as ycashd) flags both and `[cb, X, T, T, Y, Z]`
/// (body-replaceable), and not `[cb, T, T]` (B1b's verdict).
#[test]
fn merkle_guard_before_b1b() {
    use std::collections::BTreeMap;
    use yugen_ref::block::{block_shape, merkle_mutated_every_pair, merkle_root_mutated, sha256, ShapeClass};
    assert_eq!(hex::encode(sha256(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert_eq!(hex::encode(sha256(&[0u8; 64])), "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b");
    let t = |n: u32| b32("merkle", n);
    let (cb, x, tt) = (t(0), t(1), t(2));
    let r = |l: &[B32]| merkle_root_mutated(l);
    assert_eq!(r(&[cb]), (cb, false));
    assert_eq!(r(&[cb, x, tt, tt]), (r(&[cb, x, tt]).0, true));
    assert_eq!(r(&[cb, tt, tt, tt]), (r(&[cb, tt, tt]).0, true));
    assert_eq!(r(&[cb, tt, tt]).1, false);
    assert_eq!(r(&[cb, tt, x, tt]).1, false);
    // A repeated inner pair: ycashd's guard tests every pair (consensus/merkle.cpp), so it is flagged.
    let (y, z) = (t(3), t(4));
    assert!(r(&[cb, x, tt, tt, y, z]).1 && merkle_mutated_every_pair(&[cb, x, tt, tt, y, z]));
    let none = BTreeMap::new();
    let b = |l: &[(B32, bool)]| block_shape(5_000, l, &none);
    assert_eq!(b(&[(cb, false), (x, false), (tt, true)]), (ShapeClass::ValidShape, None));
    assert_eq!(b(&[(cb, false), (x, false), (tt, true), (tt, true)]), (ShapeClass::BodyReplaceable, Some("bad-txns-duplicate")));
    assert_eq!(b(&[(cb, false), (tt, true), (tt, true), (tt, true)]), (ShapeClass::BodyReplaceable, Some("bad-txns-duplicate")));
    assert_eq!(b(&[(cb, false), (tt, true), (tt, true)]), (ShapeClass::HashLevel, Some("bad-yugen-bundle-duplicate")));
    assert_eq!(b(&[(cb, false), (tt, true), (x, false), (tt, true)]), (ShapeClass::HashLevel, Some("bad-yugen-bundle-duplicate")));
    assert_eq!(b(&[(cb, false), (x, false), (y, false), (y, false)]), (ShapeClass::BodyReplaceable, Some("bad-txns-duplicate")));
    assert_eq!(b(&[(cb, false), (x, false), (tt, true), (tt, true), (y, false), (z, false)]),
               (ShapeClass::BodyReplaceable, Some("bad-txns-duplicate")));
}

/// B1b's window is "mined at most once in a chain": a bundle's bytes fix its
/// expiry `E = h_a + ANCHOR_WINDOW` (B1a), so every height at which its first
/// anchor resolves to `h_a` (B2, §8.1) lies in `[E - 95, E]`, and two such heights
/// differ by at most `BUNDLE_ONCE_WINDOW`.
#[test]
fn b1b_window_covers_every_height_a_bundle_is_valid_at() {
    use yugen_ref::transfer::{anchor_slot, anchor_valid, expiry_height, resolve_anchor};
    for ha in (ACTIVATION_HEIGHT..ACTIVATION_HEIGHT + 4 * ANCHOR_GRID * 256 + 64).step_by(ANCHOR_GRID as usize) {
        let e = expiry_height(ha);
        let valid: Vec<u32> = (ha..e + 200).filter(|&h| anchor_valid(ha, h) && resolve_anchor(anchor_slot(ha), h) == Some(ha) && h <= e).collect();
        assert_eq!(valid.first(), Some(&(e - BUNDLE_ONCE_WINDOW)));
        assert_eq!(valid.last(), Some(&e));
        assert_eq!(valid.len() as u32, BUNDLE_ONCE_WINDOW + 1);
    }
}
