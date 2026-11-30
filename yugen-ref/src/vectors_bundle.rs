//! Test vectors of specification 0.3: `bundle.json` (§15.1 to §15.5, §13.2.2)
//! and `bundle_rules.json` (§15.6, §16; since 0.3.1 the block sequences of
//! §13.3.2, §13.3.5 and §13.3.8).

use crate::block::{block_shape, bundle_once, connect_block, merkle_mutated_every_pair, merkle_root_mutated, disconnect_block, BlockEnv, BlockUndo, Chain, Item};
use crate::bundle::*;
use crate::hash::{hx, B32};
use crate::params::*;
use crate::safety::{check_block_weight, check_block_weight_with, LeafLimits, TxKind, TxWeight};
use crate::transfer::{FLAG_CANARY, FLAG_CANARY_A, FLAG_LEAFFEE};
use crate::vectors::{b32, b48, bytes, file_at, scenario, u64v};
use crate::wallet::Built;
use serde_json::{json, Value};

/// Height of the block the bundle vectors are placed in; anchors 32,000 down
/// to 31,920 are valid there.
pub const H_BLOCK: u32 = 32_005;

/// Transfer `shape` of scenario `3 * s` (network 0), anchored at grid point `s`
/// below 32,000.
pub fn built(s: u32, shape: u32) -> Built {
    let mut sc = scenario(3 * s);
    sc.anchor_height = 32_000 - ANCHOR_GRID * s;
    sc.build(shape)
}

fn deposit_inputs(tag: u32, n: usize) -> Vec<DepositInput> {
    (0..n as u32).map(|i| DepositInput { prevout: Outpoint { txid: b32("prev-txid", tag * 8 + i), index: i * 3 }, script_sig: bytes("script-sig", tag * 8 + i, 70 + 30 * i as usize) }).collect()
}

pub fn record(b: &Built, tag: u32) -> Record {
    let vb = b.transfer.value_balance;
    Record { transfer: b.transfer.clone(), vout: (vb != 0).then(|| b.ctx.vout.clone()), vin: if vb < 0 { deposit_inputs(tag, 2) } else { vec![] } }
}

/// A sub-bundle; `claimed` != 0 gives every proof of it one P2PKH payout script
/// (since 0.5.1 a record per proof, SPEC-207; here one prover for the node).
fn sub(count: u8, claimed: u16, tag: u32) -> Node {
    Node::sub(count, if claimed == 0 { vec![] } else { p2pkh(tag) })
}
/// A sub-bundle and a merge with an explicit record list (slot order).
fn subr(count: u8, recs: Vec<Vec<u8>>) -> Node {
    Node::Sub { count, recs }
}
fn mrecs(kids: Vec<Node>, recs: Vec<Vec<u8>>) -> Node {
    Node::Merge { kids, recs }
}
pub fn p2pkh(tag: u32) -> Vec<u8> {
    [&[0x76u8, 0xa9, 0x14][..], &bytes("host-pkh", tag, 20), &[0x88, 0xac]].concat()
}
pub fn p2sh(tag: u32) -> Vec<u8> {
    [&[0xa9u8, 0x14][..], &bytes("host-sh", tag, 20), &[0x87]].concat()
}
/// `TX_PQPKH`: `0x20 <keyHash:32> OP_1|OP_2 OP_CHECKPQSIG` (35 bytes).
pub fn pqpkh(tag: u32, scheme: u8) -> Vec<u8> {
    [&[0x20u8][..], &bytes("host-pq", tag, 32), &[0x50 + scheme, 0xc2]].concat()
}
/// A merge whose every proof is claimed with `script`.
fn mrec(kids: Vec<Node>, script: Vec<u8>) -> Node {
    Node::merge_with(kids, script)
}

/// A bundle over `(scenario, shape)` transfers with the given tree.
pub fn make(items: &[(u32, u32)], tree: Node) -> (Bundle, Vec<Built>) {
    let bs: Vec<Built> = items.iter().map(|&(s, shape)| built(s, shape)).collect();
    make_from(items, bs, tree)
}

/// Since 0.5.4: transfer `shape` of scenario `3 * s` with the given transparent
/// output vector in place of the scenario's (signed and proved with it).
pub fn built_with_vout(s: u32, shape: u32, vout: Vec<u8>) -> Built {
    let mut sc = scenario(3 * s);
    sc.anchor_height = 32_000 - ANCHOR_GRID * s;
    let (spends, outputs, mut bp) = sc.shape_inputs(shape);
    bp.vout = vout;
    sc.a.build(&mut sc.signer, &spends, &outputs, &bp)
}

/// A bundle over already built transfers; `items` gives each one's scenario.
pub fn make_from(items: &[(u32, u32)], bs: Vec<Built>, tree: Node) -> (Bundle, Vec<Built>) {
    let mut scs: Vec<u32> = items.iter().map(|x| x.0).collect();
    scs.sort_unstable();
    scs.dedup();
    scs.reverse(); // ascending anchor height
    let anchors = scs
        .iter()
        .map(|&s| {
            let b = &bs[items.iter().position(|x| x.0 == s).unwrap()];
            AnchorEntry { slot: b.transfer.anchor_slot, anchor_root: b.ctx.anchor_root, reg_root: b.public.reg_root, block_hash: b.ctx.anchor_block_hash }
        })
        .collect();
    let records = bs.iter().enumerate().map(|(i, b)| record(b, i as u32)).collect();
    let proofs = [bytes("proof-a", items.len() as u32, 96), bytes("proof-b", items.len() as u32, 80)];
    (Bundle { anchors, tree, records, proof_hash: [proof_hash(SYSTEM_A, &proofs[0]), proof_hash(SYSTEM_B, &proofs[1])] }, bs)
}

pub fn tree_json(n: &Node) -> Value {
    match n {
        Node::Sub { count, recs } => json!({"sub": {"count": count, "records": recs.iter().map(|r| hx(r)).collect::<Vec<_>>()}}),
        Node::Merge { kids: k, recs } => json!({"merge": k.iter().map(tree_json).collect::<Vec<_>>(), "records": recs.iter().map(|r| hx(r)).collect::<Vec<_>>()}),
    }
}

/// The four record cells of a node (slots `A`, `I1`, `I2`, `T`).
fn cells(n: &Node) -> Vec<String> {
    node_cells(n).iter().map(|c| hx(c)).collect()
}

/// Digests of every node in preorder.
fn nodes_json(n: &Node, lpis: &[B32], mode: u8, out: &mut Vec<Value>) -> usize {
    let (d, used) = node_digest(n, lpis, mode);
    let idx = out.len();
    out.push(Value::Null);
    match n {
        Node::Sub { count, .. } => {
            out[idx] = json!({"depth": 0, "count": count, "proofs": n.proofs(), "cells": cells(n), "attr": hx(&node_attr(n)), "digest": hx(&d)});
        }
        Node::Merge { kids: k, .. } => {
            out[idx] = json!({"depth": n.depth(), "count": k.len(), "proofs": n.proofs(), "cells": cells(n), "attr": hx(&node_attr(n)), "digest": hx(&d)});
            let mut at = 0;
            for c in k {
                at += nodes_json(c, &lpis[at..], mode, out);
            }
        }
    }
    used
}

fn bundle_vector(name: &str, items: &[(u32, u32)], tree: Node, mode: u8) -> (Value, Bundle, B32) {
    let (b, bs) = make(items, tree);
    bundle_vector_of(name, b, &bs, mode)
}

fn bundle_vector_of(name: &str, b: Bundle, bs: &[Built], mode: u8) -> (Value, Bundle, B32) {
    let items = bs;
    let enc = b.encode();
    assert_eq!(Bundle::decode(&enc).as_ref(), Ok(&b), "{name}");
    let (views, stmt) = bundle_views(&b, BRANCH_ID, NET_MAIN, H_BLOCK, mode).unwrap();
    let mut tv = Vec::new();
    for (i, (v, built)) in views.iter().zip(bs).enumerate() {
        // The bundle context reproduces what the wallet signed and proved.
        assert_eq!(v.transfer_hash, built.transfer_hash);
        assert_eq!(v.public, built.public);
        let r = &b.records[i];
        let prevouts: Vec<Outpoint> = r.vin.iter().map(|x| x.prevout).collect();
        let inputs: Vec<Value> = (0..r.vin.len())
            .map(|k| {
                let amount = 1_000_000 + 77 * k as u64;
                let code = bytes("script-code", (i * 8 + k) as u32, 25);
                json!({"txid": hx(&prevouts[k].txid), "index": prevouts[k].index, "script_sig": hx(&r.vin[k].script_sig), "amount": amount.to_string(), "script_code": hx(&code),
                    "sighash": hx(&deposit_sighash(BRANCH_ID, NET_MAIN, &v.transfer_hash, &prevouts, k as u32, amount, &code))})
            })
            .collect();
        tv.push(json!({"anchor_height": v.anchor_height, "transfer_hash": hx(&v.transfer_hash), "fee": v.public.fee.to_string(),
            "pi_bytes": hx(&leaf_pi_bytes(&v.public)), "lpi": hx(&v.lpi), "vout": r.vout.as_ref().map(|x| hx(x)),
            "prevouts_hash": (!prevouts.is_empty()).then(|| hx(&prevouts_hash(&prevouts))), "inputs": inputs}));
    }
    let lpis: Vec<B32> = views.iter().map(|v| v.lpi).collect();
    let mut nodes = Vec::new();
    nodes_json(&b.tree, &lpis, mode, &mut nodes);
    let n = items.len() as u32;
    let v = json!({"kind": "bundle", "name": name, "branch_id": BRANCH_ID, "network": NET_MAIN, "height": H_BLOCK, "auth_mode": mode,
        "encoding": hx(&enc), "length": enc.len(), "tree": tree_json(&b.tree), "payees": b.tree.payees().iter().map(|x| hx(x)).collect::<Vec<_>>(), "depth": b.tree.depth(), "proofs": b.tree.proofs(),
        "anchors": b.anchors.iter().map(|a| json!({"slot": a.slot, "anchor_root": hx(&a.anchor_root), "reg_root": hx(&a.reg_root)})).collect::<Vec<_>>(),
        "transfers": tv, "nodes_preorder": nodes, "bstmt": hx(&stmt),
        // Since 0.5.4 (§15.5): every transparent output the bundle creates, with its index.
        "outputs": record_outputs(&b).iter().map(|(t, j, v, sc)| json!({"transfer": t, "index": j, "value": v.to_string(), "script": hx(sc)})).collect::<Vec<_>>(),
        "anchor_height": bundle_anchor_height(&b, H_BLOCK), "expiry_height": bundle_anchor_height(&b, H_BLOCK).map(crate::transfer::expiry_height),
        "proof_a": hx(&bytes("proof-a", n, 96)), "proof_b": hx(&bytes("proof-b", n, 80)),
        "proof_hash_a": hx(&b.proof_hash[0]), "proof_hash_b": hx(&b.proof_hash[1])});
    (v, b, stmt)
}

/// Since 0.5.4: envelope vectors. `fields` are the transaction's own transparent
/// input and output counts, whether it has a Sprout or Sapling part, its lock
/// time and expiry height; `result` is `ok` or the `EnvelopeError`.
fn envelope_vectors(kept: &[(Bundle, B32, u8)], out: &mut Vec<Value>) {
    let ok = |ha: u32| Envelope { vin: 0, vout: 0, shielded: false, lock_time: 0, expiry_height: ha + ANCHOR_WINDOW };
    let mut push = |name: &str, tx: &str, base: &str, enc: &[u8], h: u32, e: Envelope, r: Result<(), EnvelopeError>| {
        out.push(json!({"kind": "envelope", "name": name, "tx": tx, "base": base, "encoding": hx(enc), "height": h,
            "fields": {"vin": e.vin, "vout": e.vout, "shielded": e.shielded, "lock_time": e.lock_time, "expiry_height": e.expiry_height},
            "result": match r { Ok(()) => "ok".to_string(), Err(x) => format!("{x:?}") }}));
    };
    // Bundles: "six-anchors" (table 31,920 to 32,000) and "withdrawal" (outputs in its records).
    for (base, idx) in [("six-anchors", 11usize), ("withdrawal", 2)] {
        let b = &kept[idx].0;
        let enc = b.encode();
        let ha = bundle_anchor_height(b, H_BLOCK).unwrap();
        let mut cases: Vec<(String, u32, Envelope)> = vec![
            ("bundle-ok".into(), H_BLOCK, ok(ha)),
            ("bundle-transparent-input".into(), H_BLOCK, Envelope { vin: 1, ..ok(ha) }),
            ("bundle-transparent-output".into(), H_BLOCK, Envelope { vout: 1, ..ok(ha) }),
            ("bundle-sapling-part".into(), H_BLOCK, Envelope { shielded: true, ..ok(ha) }),
            ("bundle-lock-time-1".into(), H_BLOCK, Envelope { lock_time: 1, ..ok(ha) }),
            ("bundle-lock-time-a-past-timestamp".into(), H_BLOCK, Envelope { lock_time: 500_000_000, ..ok(ha) }),
            ("bundle-expiry-zero".into(), H_BLOCK, Envelope { expiry_height: 0, ..ok(ha) }),
            ("bundle-expiry-one-below".into(), H_BLOCK, Envelope { expiry_height: ha + ANCHOR_WINDOW - 1, ..ok(ha) }),
            ("bundle-expiry-one-above".into(), H_BLOCK, Envelope { expiry_height: ha + ANCHOR_WINDOW + 1, ..ok(ha) }),
        ];
        let last = bundle_last_anchor(b, H_BLOCK);
        if last != ha {
            cases.push(("bundle-expiry-from-the-last-entry".into(), H_BLOCK, ok(last)));
            // At the last height the first entry is valid, the same expiry; one block later it resolves at no height.
            cases.push(("bundle-at-its-expiry-height".into(), ha + ANCHOR_WINDOW, ok(ha)));
            cases.push(("bundle-one-block-after-its-expiry".into(), ha + ANCHOR_WINDOW + 1, ok(ha)));
        }
        for (name, h, e) in cases {
            let r = check_bundle_envelope(b, h, &e);
            push(&format!("{base}-{name}"), "bundle", base, &enc, h, e, r);
        }
    }
    // Leaves (§7.9 rule 1a since 0.5.3): a transfer without VB and a withdrawal.
    for (base, shape) in [("plain", 0u32), ("withdrawal", 4)] {
        let t = built(0, shape).transfer;
        let enc = t.encode();
        let ha = crate::transfer::resolve_anchor(t.anchor_slot, H_BLOCK).unwrap();
        let vb = t.value_balance != 0;
        // A withdrawal leaf's outputs are the transaction's own (one here).
        let be = Envelope { vout: vb as usize, ..ok(ha) };
        let mut cases: Vec<(&str, Envelope)> = vec![
            ("leaf-ok", be),
            ("leaf-sapling-part", Envelope { shielded: true, ..be }),
            ("leaf-lock-time-1", Envelope { lock_time: 1, ..be }),
            ("leaf-expiry-one-above", Envelope { expiry_height: ha + ANCHOR_WINDOW + 1, ..be }),
        ];
        if vb {
            // With a transparent input the input signatures cover lock time and expiry (§7.9 rule 1a).
            cases.push(("leaf-with-an-input-free-lock-time-and-expiry", Envelope { vin: 1, lock_time: 7, expiry_height: 0, ..be }));
        } else {
            cases.push(("leaf-transparent-output", Envelope { vout: 1, ..be }));
            cases.push(("leaf-transparent-input", Envelope { vin: 1, ..be }));
        }
        for (name, e) in cases {
            let r = check_leaf_envelope(&t, H_BLOCK, &e);
            push(&format!("{base}-{name}"), "leaf", base, &enc, H_BLOCK, e, r);
        }
    }
}

fn bundle_last_anchor(b: &Bundle, h: u32) -> u32 {
    crate::transfer::resolve_anchor(b.anchors.last().unwrap().slot, h).unwrap()
}

/// Since 0.4.9 (SPEC-201): the tree shape 4/4/5, as the tree field alone; `result`
/// is `ok` or the error of `decode_tree`. Replaces the `tree-limits` kind of 0.3.2:
/// `BUNDLE_TRANSFERS_MAX` and `MAX_TREE_PROOFS` are unreachable within the shape.
fn tree_shape_vectors(out: &mut Vec<Value>) {
    let m = |k: Vec<Node>| Node::merge(k);
    let lift = |mut t: Node, n: usize| { for _ in 0..n { t = Node::merge(vec![t]); } t };
    let full = (0..5).fold(sub(4, 0, 0), |t, _| m(vec![t; 4]));
    let cases: Vec<(&str, Node)> = vec![
        // 4 x 4^5 = 4,096 transfers; 4,096 leaves + 1,024 sub-bundles + 341 merges = 5,461 proofs.
        ("full-tree-4-4-5", full),
        ("one-leaf", sub(1, 0, 0)),
        ("one-leaf-under-five-merges", lift(sub(1, 0, 0), 5)),
        ("sixth-merge-level-refused", lift(sub(1, 0, 0), 6)),
        ("merge-of-4", m(vec![sub(1, 0, 0); 4])),
        ("merge-of-5-refused", m(vec![sub(1, 0, 0); 5])),
        ("sub-bundle-of-4", sub(4, 0, 0)),
        ("sub-bundle-of-5-refused", sub(5, 0, 0)),
    ];
    for (name, tree) in cases {
        let enc = encode_tree(&tree);
        let result = match decode_tree(&enc) {
            Ok(t) => { assert_eq!(t, tree); "ok".to_string() }
            Err(e) => format!("{e:?}"),
        };
        out.push(json!({"kind": "tree-shape", "name": name, "tree_encoding": hx(&enc), "transfers": tree.transfers(), "proofs": tree.proofs(),
            "depth": tree.depth(), "result": result}));
    }
}

pub fn v_bundle() -> Value {
    let mut out = Vec::new();
    let m = |k: Vec<Node>| Node::merge(k);
    let cases: Vec<(&str, Vec<(u32, u32)>, Node, u8)> = vec![
        ("one-transfer-no-host", vec![(0, 0)], sub(1, 0, 0), 0),
        ("three-transfers-one-host", vec![(0, 0), (0, 5), (1, 1)], sub(3, 250, 1), 0),
        ("withdrawal", vec![(1, 4), (2, 0)], sub(2, 500, 2), 0),
        ("deposit-with-change", vec![(2, 3), (1, 5)], sub(2, 100, 3), 0),
        ("merge-of-two-sub-bundles", vec![(0, 0), (1, 8), (2, 4), (3, 3)], m(vec![sub(1, 300, 4), sub(3, 0, 0)]), 0),
        ("depth-two-mixed-siblings", vec![(0, 5), (1, 0), (1, 5), (2, 9), (3, 8)], m(vec![m(vec![sub(2, 500, 5), sub(1, 10, 6)]), sub(2, 1, 7)]), 0),
        ("depth-three", vec![(0, 0), (1, 5), (2, 0), (3, 5)], m(vec![m(vec![m(vec![sub(1, 20, 14), sub(1, 30, 15)]), sub(1, 0, 0)]), sub(1, 40, 16)]), 0),
        ("merge-of-one-child", vec![(4, 0), (4, 5)], m(vec![sub(2, 125, 8)]), 0),
        ("packages-on-chain", vec![(0, 1), (1, 2), (2, 7)], m(vec![sub(2, 400, 9), sub(1, 400, 9)]), 0),
        ("same-transfer-twice", vec![(0, 0), (0, 0), (0, 4)], sub(3, 50, 10), 0),
        ("auth-mode-1", vec![(0, 6), (3, 6)], m(vec![m(vec![sub(1, 0, 0)]), m(vec![sub(1, 499, 11)])]), 1),
        ("six-anchors", vec![(5, 0), (4, 0), (3, 0), (2, 0), (1, 0), (0, 0)], m(vec![sub(4, 200, 12), sub(2, 200, 13)]), 0),
        // Since 0.5.0 (SPEC-202, SPEC-203): records on merges, every payout template.
        ("records-every-template", vec![(0, 0), (1, 5), (2, 0), (3, 5), (4, 0)],
            mrec(vec![mrec(vec![Node::sub(1, p2sh(31)), Node::sub(1, pqpkh(32, 1))], pqpkh(33, 2)), sub(3, 1, 34)], p2pkh(35)), 0),
        ("claimed-merge-over-unclaimed-subs", vec![(0, 0), (1, 0), (2, 0)], mrec(vec![sub(2, 0, 0), sub(1, 0, 0)], pqpkh(36, 2)), 0),
        ("same-script-on-sub-and-merge", vec![(0, 5), (1, 5)], mrec(vec![Node::sub(1, pqpkh(37, 2)), sub(1, 0, 0)], pqpkh(37, 2)), 0),
        // Since 0.5.1 (SPEC-207, SPEC-208): a record per proof. A sub-bundle of 3 with four provers,
        // one of 1 with its Internal proof unclaimed, a merge of 2 with three provers; then a merge
        // of 3 whose only claimed slot is `I2`, over a sub-bundle of 4 whose `A` and `T` are one prover.
        ("a-record-per-proof", vec![(0, 0), (1, 5), (2, 0), (3, 5)],
            mrecs(vec![subr(3, vec![pqpkh(40, 1), p2pkh(41), p2sh(42), pqpkh(43, 2)]), subr(1, vec![p2pkh(44), vec![], p2pkh(45)])], vec![pqpkh(46, 2), pqpkh(47, 1), p2sh(48)]), 0),
        ("one-internal-slot-claimed", vec![(0, 0), (1, 0), (2, 0), (3, 0), (4, 0), (0, 5)],
            mrecs(vec![subr(4, vec![pqpkh(49, 1), vec![], vec![], pqpkh(49, 1)]), sub(1, 0, 0), sub(1, 0, 0)], vec![vec![], vec![], pqpkh(50, 2), vec![]]), 0),
    ];
    let mut kept = Vec::new();
    for (name, items, tree, mode) in &cases {
        let (v, b, stmt) = bundle_vector(name, items, tree.clone(), *mode);
        out.push(v);
        kept.push((b, stmt, *mode));
    }
    // Since 0.5.4 (§15.1, §15.5): VB records at the edges of their encoding. A
    // withdrawal of three outputs (a P2SH output, a 253-byte script whose length
    // takes the 3-byte compact size, a zero-value output with an empty script), a
    // deposit with no change (`vout` is the one byte 0x00) and two inputs (script
    // signatures of 106 and 253 bytes), and a transfer without VB.
    {
        let w = 2_000_000_000u64;
        let out_of = |v: u64, sc: &[u8], o: &mut Vec<u8>| { o.extend_from_slice(&v.to_le_bytes()); write_compact(o, sc.len() as u64); o.extend_from_slice(sc); };
        let mut wv = vec![3u8];
        out_of(w - 1_000, &p2sh(60), &mut wv);
        out_of(1_000, &bytes("long-script", 61, 253), &mut wv);
        out_of(0, &[], &mut wv);
        let items = [(1u32, 4u32), (2, 3), (0, 0)];
        let bs = vec![built_with_vout(1, 4, wv), built_with_vout(2, 3, vec![0]), built(0, 0)];
        let (mut b, bs) = make_from(&items, bs, sub(3, 1, 62));
        b.records[1].vin = vec![
            DepositInput { prevout: Outpoint { txid: b32("prev-txid", 630), index: 0 }, script_sig: bytes("script-sig", 630, 106) },
            DepositInput { prevout: Outpoint { txid: b32("prev-txid", 630), index: 1 }, script_sig: bytes("script-sig", 631, 253) },
        ];
        let (v, b, stmt) = bundle_vector_of("vb-records-at-the-edges", b, &bs, 0);
        out.push(v);
        kept.push((b, stmt, 0));
    }
    // What the statement binds: each change gives another `bstmt`, so a proof of
    // the base statement MUST NOT verify for it.
    {
        let (base, stmt, mode) = &kept[5];
        let (views, _) = bundle_views(base, BRANCH_ID, NET_MAIN, H_BLOCK, *mode).unwrap();
        let lpis: Vec<B32> = views.iter().map(|v| v.lpi).collect();
        let mut alt = |name: &str, tree: Node, lp: Vec<B32>, md: u8| {
            let s = bundle_statement(&tree, &lp, md);
            assert_ne!(&s, stmt, "{name}");
            out.push(json!({"kind": "statement-differs", "base": "depth-two-mixed-siblings", "name": name, "tree": tree_json(&tree),
                "lpis": lp.iter().map(|x| hx(x)).collect::<Vec<_>>(), "auth_mode": md, "bstmt": hx(&s)}));
        };
        let t = |a: Node, b: Node, c: Node| Node::merge(vec![Node::merge(vec![a, b]), c]);
        let scr = |n: &Node| n.records()[0].1.to_vec();
        let (h5, h6, h7) = (sub(2, 500, 5), sub(1, 10, 6), sub(2, 1, 7));
        alt("merge-claimed", Node::merge(vec![mrec(vec![h5.clone(), h6.clone()], pqpkh(98, 2)), h7.clone()]), lpis.clone(), 0);
        alt("root-claimed", mrec(vec![Node::merge(vec![h5.clone(), h6.clone()]), h7.clone()], pqpkh(98, 2)), lpis.clone(), 0);
        alt("another-host-script", t(sub(2, 500, 99), h6.clone(), h7.clone()), lpis.clone(), 0);
        alt("hosts-exchanged", t(Node::sub(2, scr(&h6)), Node::sub(1, scr(&h5)), h7.clone()), lpis.clone(), 0);
        alt("merger-takes-a-record", t(h5.clone(), Node::sub(1, scr(&h7)), h7.clone()), lpis.clone(), 0);
        alt("counts-moved-between-sub-bundles", t(sub(1, 500, 5), Node::sub(2, scr(&h6)), h7.clone()), lpis.clone(), 0);
        alt("two-leaves-exchanged", t(h5.clone(), h6.clone(), h7.clone()), { let mut l = lpis.clone(); l.swap(0, 1); l }, 0);
        alt("flattened-to-one-merge", Node::merge(vec![h5.clone(), h6.clone(), h7.clone()]), lpis.clone(), 0);
        alt("wrapped-in-a-merge-of-one", Node::merge(vec![Node::merge(vec![h5.clone(), h6.clone()]), Node::merge(vec![h7.clone()])]), lpis.clone(), 0);
        alt("other-auth-mode", t(h5.clone(), h6.clone(), h7.clone()), lpis.clone(), 1);
        alt("one-sub-bundle-same-leaves", Node::sub(5, scr(&h5)), lpis.clone(), 0);
        // Since 0.5.1 (SPEC-208): every slot is bound in its own position.
        let (a5, a6) = (scr(&h5), scr(&h6));
        alt("one-slot-another-script", t(subr(2, vec![a5.clone(), a6.clone(), a5.clone()]), h6.clone(), h7.clone()), lpis.clone(), 0);
        alt("one-slot-unclaimed", t(subr(2, vec![a5.clone(), a5.clone(), vec![]]), h6.clone(), h7.clone()), lpis.clone(), 0);
        alt("a-and-top-exchanged", t(subr(2, vec![a6.clone(), a5.clone(), a5.clone()]), subr(1, vec![a5.clone(), a6.clone(), a6.clone()]), h7.clone()), lpis.clone(), 0);
        alt("internal-record-on-the-merge", Node::merge(vec![mrecs(vec![subr(2, vec![a5.clone(), vec![], a5.clone()]), h6.clone()], vec![vec![], a5.clone(), vec![]]), h7.clone()]), lpis.clone(), 0);
    }
    // M1 and S7 (0.4, SPEC-146): the leaf binding of each system over `pi`, and
    // every 48-byte public input bound on all 48 bytes. Bytes 32 and 47 of each
    // of P1, P3 and P9 flipped in turn: `lpi`, `E_A`'s input and output and
    // `E_B`'s words all change.
    {
        let (base, _, mode) = &kept[0];
        let (views, _) = bundle_views(base, BRANCH_ID, NET_MAIN, H_BLOCK, *mode).unwrap();
        let pi = leaf_pi_bytes(&views[0].public);
        let row = |name: &str, x: &[u8]| json!({"name": name, "pi": hx(x), "lpi": hx(&crate::hash::h(crate::hash::Dom::LeafPi, &[x])),
            "e_a_input": hx(&ea_input(x)), "e_a": hx(&ea(x)), "e_b_words": hx(&eb_bytes(x))});
        let mut alts = Vec::new();
        for (field, off) in [("anchor_root", 0usize), ("cm_1", 112), ("cm_2", 160), ("reg_root", 297)] {
            for b in [32usize, 47] {
                let mut x = pi.clone();
                x[off + b] ^= 0x01;
                assert_ne!(ea(&x), ea(&pi));
                assert_ne!(crate::hash::h(crate::hash::Dom::LeafPi, &[&x]), views[0].lpi);
                alts.push(row(&format!("{field}-byte-{b}"), &x));
            }
        }
        out.push(json!({"kind": "leaf-binding", "base": row("valid", &pi), "altered": alts}));
    }
    // S7 (SPEC-135): a bundle whose table slot resolves only below the activation
    // height is refused at B2; without the bound the slot would resolve.
    {
        let (mut b, _) = make(&[(0, 0)], sub(1, 0, 0));
        let h_low = ACTIVATION_HEIGHT + 20;
        let below = ACTIVATION_HEIGHT - 16;
        b.anchors[0].slot = crate::transfer::anchor_slot(below);
        b.records[0].transfer.anchor_slot = b.anchors[0].slot;
        let enc = b.encode();
        let err = bundle_views(&b, BRANCH_ID, NET_MAIN, h_low, 0).expect_err("below activation");
        out.push(json!({"kind": "anchor-below-activation", "name": "table-slot-resolves-below-activation", "encoding": hx(&enc), "height": h_low,
            "activation_height": ACTIVATION_HEIGHT, "slots": b.anchors.iter().map(|a| a.slot).collect::<Vec<_>>(),
            "resolved_without_the_bound": below, "error": format!("{err:?}")}));
        let ok = ACTIVATION_HEIGHT;
        b.anchors[0].slot = crate::transfer::anchor_slot(ok);
        b.records[0].transfer.anchor_slot = b.anchors[0].slot;
        let r = bundle_views(&b, BRANCH_ID, NET_MAIN, h_low, 0);
        assert!(r.is_ok());
        out.push(json!({"kind": "anchor-below-activation", "name": "table-slot-at-the-activation-height", "encoding": hx(&b.encode()), "height": h_low,
            "activation_height": ACTIVATION_HEIGHT, "slots": b.anchors.iter().map(|a| a.slot).collect::<Vec<_>>(),
            "resolved_without_the_bound": ok, "error": null}));
    }
    // Decoding rejections (rule B1).
    {
        let (b, _) = make(&[(0, 0), (1, 4), (2, 3)], Node::merge(vec![sub(2, 300, 20), sub(1, 0, 0)]));
        let mut rej = |name: &str, bytes: Vec<u8>| {
            let err = format!("{:?}", Bundle::decode(&bytes).expect_err(name));
            out.push(json!({"kind": "decode-reject", "name": name, "encoding": hx(&bytes), "error": err}));
        };
        let with = |f: &dyn Fn(&mut Bundle)| { let mut x = b.clone(); f(&mut x); x.encode() };
        let raw = |f: &dyn Fn(&mut Vec<u8>)| { let mut e = b.encode(); f(&mut e); e };
        let tree_at = 2 + ANCHOR_ENTRY_LEN * b.anchors.len();
        rej("version-1", raw(&|e| e[0] = 1));
        rej("no-anchors", with(&|x| x.anchors.clear()));
        rej("seven-anchors", with(&|x| { let a = x.anchors[0].clone(); x.anchors = (0..7).map(|i| AnchorEntry { slot: a.slot.wrapping_add(i), ..a.clone() }).collect(); }));
        rej("anchors-descending", with(&|x| x.anchors.reverse()));
        rej("anchor-slot-repeated", with(&|x| x.anchors[1].slot = x.anchors[0].slot));
        rej("anchor-span-above-five", with(&|x| x.anchors[2].slot = x.anchors[0].slot.wrapping_add(6)));
        rej("anchor-unused", with(&|x| { x.records.remove(2); x.tree = sub(2, 300, 20); }));
        rej("anchor-missing", with(&|x| { x.anchors.remove(0); }));
        // Since 0.5.1 (SPEC-213) the tree field starts with the payee table: here one entry
        // (2 + 26 bytes), then the nodes.
        let nodes_at = tree_at + 2 + 26;
        let tree_len = encode_tree(&b.tree).len();
        let tf = |field: Vec<u8>| { let mut e = b.encode(); e.splice(tree_at..tree_at + tree_len, field); e };
        rej("tree-kind-2", raw(&|e| e[nodes_at] = 2));
        rej("sub-bundle-of-zero", with(&|x| x.tree = Node::merge(vec![sub(3, 300, 20), sub(0, 0, 0)])));
        rej("sub-bundle-of-5", with(&|x| x.tree = sub(5, 300, 20)));
        rej("merge-of-zero", with(&|x| x.tree = Node::merge(vec![])));
        rej("merge-of-5", with(&|x| x.tree = Node::merge((0..5).map(|_| sub(1, 0, 0)).collect())));
        // Since 0.4.9 (SPEC-201): depth 5 at most; the transfer total and MAX_TREE_PROOFS are
        // unreachable within the shape, so their rejections of 0.3.1 and 0.3.2 are gone.
        rej("depth-six", with(&|x| { let mut t = sub(3, 300, 20); for _ in 0..6 { t = Node::merge(vec![t]); } x.tree = t; }));
        // Since 0.5.0 (SPEC-203): a record script is empty or an exact P2SH, P2PKH or TX_PQPKH
        // template; a merge of one child carries none. Since 0.5.1 (SPEC-207): a record is
        // `script_len || script` (no share), 3 records for 1 or 2 inputs and 4 for 3 or 4.
        let s3 = |script: Vec<u8>| Node::sub(3, script);
        // The payee table (SPEC-213): every entry a template, no script twice, every entry used,
        // in first-use order; an index is 0 or within the table.
        let two = Node::merge(vec![subr(2, vec![p2pkh(20), pqpkh(21, 1), p2pkh(20)]), sub(1, 0, 0)]);
        rej("payee-index-beyond-the-table", raw(&|e| { e[nodes_at + 4] = 2; }));
        rej("payee-table-not-in-first-use-order", tf(encode_tree_with(&two, &[pqpkh(21, 1), p2pkh(20)])));
        rej("payee-unused", tf(encode_tree_with(&b.tree, &[p2pkh(20), p2sh(22)])));
        rej("payee-twice-in-the-table", tf(encode_tree_with(&two, &[p2pkh(20), p2pkh(20)])));
        rej("payee-empty-script", tf(encode_tree_with(&Node::merge(vec![sub(2, 0, 0), sub(1, 0, 0)]), &[vec![]])));
        rej("payee-count-above-the-maximum", raw(&|e| { e[tree_at..tree_at + 2].copy_from_slice(&(RECORD_RUN_MAX as u16 + 1).to_le_bytes()); }));
        rej("payee-table-missing", raw(&|e| { e.drain(tree_at..nodes_at); }));
        rej("three-inputs-three-records", with(&|x| x.tree = subr(3, vec![p2pkh(20); 3])));
        rej("two-inputs-four-records", with(&|x| { x.records.remove(2); x.anchors.remove(0); x.tree = subr(2, vec![p2pkh(20); 4]); }));
        rej("one-slot-not-a-template", with(&|x| x.tree = subr(3, vec![p2pkh(20), vec![0x51], vec![], p2pkh(20)])));
        rej("script-of-24-bytes", with(&|x| x.tree = s3(p2pkh(20)[..24].to_vec())));
        rej("script-of-1-byte", with(&|x| x.tree = s3(vec![0x51])));
        rej("script-of-64-bytes", with(&|x| x.tree = s3(vec![0x51; 64])));
        rej("p2pkh-wrong-opcode", with(&|x| x.tree = s3({ let mut v = p2pkh(20); v[24] = 0xad; v })));
        rej("p2sh-wrong-push", with(&|x| x.tree = s3({ let mut v = p2sh(20); v[1] = 0x15; v })));
        rej("pqpkh-scheme-3", with(&|x| x.tree = s3(pqpkh(20, 3))));
        rej("pqpkh-checksig", with(&|x| x.tree = s3({ let mut v = pqpkh(20, 1); v[34] = 0xac; v })));
        rej("merge-script-not-a-template", with(&|x| x.tree = mrec(vec![sub(2, 300, 20), sub(1, 0, 0)], vec![0x6a; 25])));
        rej("merge-of-one-with-record", with(&|x| x.tree = mrecs(vec![sub(3, 300, 20)], vec![pqpkh(21, 1)])));
        rej("transfer-fee-class-4", with(&|x| x.records[0].transfer.fee_class = 4));
        rej("canary-root-claim-in-a-bundle", with(&|x| x.records[0].transfer.canary = true));
        rej("canary-a-claim-in-a-bundle", with(&|x| x.records[0].transfer.aux_flags = FLAG_CANARY_A));
        rej("funded-canary-nullifier", with(&|x| x.records[0].transfer.nf[1] = crate::tree::canary_nullifier().0));
        rej("withdrawal-outputs-below-value-balance", with(&|x| x.records[1].vout.as_mut().unwrap()[1] ^= 1));
        rej("withdrawal-without-outputs", with(&|x| x.records[1].vout = Some(vec![0])));
        rej("output-count-not-canonical", with(&|x| { let v = x.records[1].vout.as_mut().unwrap(); let mut n = vec![0xfd, 0x01, 0x00]; n.extend_from_slice(&v[1..]); *v = n; }));
        rej("output-above-max-money", with(&|x| { let v = x.records[2].vout.as_mut().unwrap(); v[1..9].copy_from_slice(&(MAX_MONEY + 1).to_le_bytes()); }));
        // Since 0.5.4 (§15.1): every compact size of a VB record in its shortest form, every
        // running sum of a transfer's outputs within MAX_MONEY, a withdrawal's outputs exactly
        // its value balance (above it too).
        rej("output-script-length-not-canonical", with(&|x| { let v = x.records[1].vout.as_mut().unwrap(); v.splice(9..10, [0xfd, 25, 0]); }));
        rej("outputs-sum-above-max-money", with(&|x| { let mut v = vec![2u8]; for _ in 0..2 { v.extend_from_slice(&(MAX_MONEY / 2 + 1).to_le_bytes()); v.push(0); } x.records[2].vout = Some(v); }));
        rej("withdrawal-outputs-above-value-balance", with(&|x| { let v = x.records[1].vout.as_mut().unwrap(); v[0] = 2; v.extend_from_slice(&1u64.to_le_bytes()); v.push(0); }));
        {
            let r = &b.records[2];
            let vin_len = 1 + r.vin.iter().map(|i| 36 + 1 + i.script_sig.len()).sum::<usize>();
            let at = b.encode().len() - 64 - vin_len;
            rej("deposit-input-count-not-canonical", raw(&|e| { let n = e[at]; e.splice(at..at + 1, [0xfd, n, 0]); }));
            rej("deposit-script-sig-length-not-canonical", raw(&|e| { let l = e[at + 37]; e.splice(at + 37..at + 38, [0xfd, l, 0]); }));
            rej("deposit-script-sig-truncated", raw(&|e| { e.truncate(at + 37); e.push(0xfd); e.extend_from_slice(&0xffffu16.to_le_bytes()); }));
        }
        rej("deposit-without-inputs", with(&|x| x.records[2].vin.clear()));
        rej("deposit-prevout-repeated", with(&|x| x.records[2].vin[1].prevout = x.records[2].vin[0].prevout));
        // SPEC-133, SPEC-135: an anchor entry of the 0.3 length (32-byte roots, no block hash).
        rej("anchor-entry-at-0.3-length", raw(&|e| { let start = 2; for a in (0..b.anchors.len()).rev() { let at = start + a * ANCHOR_ENTRY_LEN; e.drain(at + 1 + 32..at + 1 + 48); e.drain(at + 1 + 32 + 32..at + 1 + 32 + 48); e.drain(at + 65..at + 65 + 32); } }));
        rej("truncated", raw(&|e| { e.pop(); }));
        rej("trailing-byte", raw(&|e| e.push(0)));
    }
    // Since 0.5.4: the envelope of a bundle (rule B1a) and of a leaf (§7.9 rule 1a, 0.5.3).
    envelope_vectors(&kept, &mut out);
    // Since 0.5.4 (§15.5): the coins a deposit in a bundle may spend.
    for (name, sc) in [("p2pkh", p2pkh(70)), ("tx-pqpkh-scheme-1", pqpkh(71, 1)), ("tx-pqpkh-scheme-2", pqpkh(72, 2)), ("p2sh", p2sh(73)),
        ("tx-pqpkh-scheme-3", pqpkh(74, 3)), ("empty", vec![]), ("op-true", vec![0x51]), ("p2pkh-one-byte-longer", [p2pkh(75), vec![0x87]].concat()),
        ("p2pkh-checksigverify", { let mut v = p2pkh(76); v[24] = 0xad; v })] {
        out.push(json!({"kind": "deposit-script", "name": name, "script": hx(&sc), "accepted": deposit_script_ok(&sc)}));
    }
    tree_shape_vectors(&mut out);
    // Fees (7.1, 16.1): the fee class ladder with and without the leaf surcharge.
    for class in 0u8..4 {
        for leaf in [false, true] {
            let mut t = built(0, 0).transfer;
            t.fee_class = class;
            t.aux_flags = if leaf { FLAG_LEAFFEE } else { 0 };
            out.push(json!({"kind": "fee", "fee_class": class, "flags": t.flags(), "leaffee": leaf, "fee": t.fee().to_string()}));
        }
    }
    let _ = FLAG_CANARY;
    // The recursion canary (13.2.2).
    for (system, mode, n) in [(SYSTEM_A, 0u8, 1u32), (SYSTEM_B, 0, 1), (SYSTEM_A, 1, 2), (SYSTEM_B, 1, 3)] {
        let vout = [&[0x01u8][..], &BOUNTY_AT_CLAIM.to_le_bytes(), &[25, 0x76, 0xa9, 0x14], &bytes("claimant", n, 20), &[0x88, 0xac]].concat();
        let p = recursion_canary_public(BRANCH_ID, NET_MAIN, system, &vout, mode);
        assert!(crate::statement::precheck(&p, mode).is_err());
        out.push(json!({"kind": "recursion-canary", "branch_id": BRANCH_ID, "network": NET_MAIN, "system": system, "auth_mode": mode, "vout": hx(&vout),
            "pi_bytes": hx(&leaf_pi_bytes(&p)), "lpi": hx(&leaf_pi_digest(&p)), "bstmt": hx(&recursion_canary_statement(BRANCH_ID, NET_MAIN, system, &vout, mode)),
            "precheck": "C0"}));
    }
    file_at("0.5.4", "bundle encoding, bundle statement, deposit signature digest, recursion canary, tree shape (0.4.9), a payout record per proof, the node-recs cell and the payee table (0.5.1), VB records, the transparent outputs a bundle creates, the coins a deposit may spend and the envelope (0.5.4)", "15, 13.2.2, 7.9", out)
}

// ----------------------------------------------------------- rule vectors

fn op(tag: u32, index: u32) -> Outpoint {
    Outpoint { txid: b32("utxo", tag), index }
}

fn tv(a: u32, b: u32, class: u8) -> TView {
    TView { nf: [b32("rule-nf", a), b32("rule-nf", b)], fee: BASE_FEE << class, class_fee: BASE_FEE << class, vb_in: 0, vb_out: 0, vin: vec![], vout: vec![], vout_scripts: vec![] }
}
fn wd(a: u32, b: u32, outs: &[u64]) -> TView {
    TView { vb_out: outs.iter().sum(), vout: outs.to_vec(), ..tv(a, b, 0) }
}
fn dep(a: u32, b: u32, vb_in: u64, ins: &[(u32, u32, bool)], change: &[u64]) -> TView {
    TView { vb_in, vin: ins.iter().map(|&(t, i, ok)| InView { prevout: op(t, i), sig_ok: ok }).collect(), vout: change.to_vec(), ..tv(a, b, 0) }
}

fn pool_json(p: &Pool) -> Value {
    json!({"nullifiers": p.nullifiers.iter().map(|x| hx(x)).collect::<Vec<_>>(), "commitments": p.commitments.to_string(), "balance": p.balance.to_string(),
        "utxos": p.utxos.iter().map(|(o, u)| utxo_json(o, u)).collect::<Vec<_>>()})
}

/// A coin; since SPEC-235 `height` (a coin the model created), `coinbase` (when
/// true) and `deposit_ok` (when false) are written only when they say something.
fn utxo_json(o: &Outpoint, u: &Utxo) -> Value {
    let mut v = json!({"txid": hx(&o.txid), "index": o.index, "value": u.value.to_string(), "spendable_from": u.spendable_from});
    if let Some(x) = u.height {
        v["height"] = json!(x);
    }
    if u.coinbase {
        v["coinbase"] = json!(true);
    }
    if !u.deposit_ok {
        v["deposit_ok"] = json!(false);
    }
    v
}

fn view_json(b: &BView) -> Value {
    let mut v = json!({"txid": hx(&b.txid), "tree": tree_json(&b.tree),
        "transfers": b.transfers.iter().map(|t| json!({"nf_1": hx(&t.nf[0]), "nf_2": hx(&t.nf[1]), "fee": t.fee.to_string(), "class_fee": t.class_fee.to_string(), "vb_in": t.vb_in.to_string(), "vb_out": t.vb_out.to_string(),
            "vin": t.vin.iter().map(|x| json!({"txid": hx(&x.prevout.txid), "index": x.prevout.index, "sig_ok": x.sig_ok})).collect::<Vec<_>>(),
            "vout": t.vout.iter().map(|v| v.to_string()).collect::<Vec<_>>()})).collect::<Vec<_>>()});
    // Since SPEC-235: a transfer's `vout_scripts`, written only when the model has them.
    for (i, t) in b.transfers.iter().enumerate() {
        if !t.vout_scripts.is_empty() {
            v["transfers"][i]["vout_scripts"] = json!(t.vout_scripts.iter().map(|x| hx(x)).collect::<Vec<_>>());
        }
    }
    v
}

/// Every record of a bundle in preorder (§13.3.3 since 0.5.0).
pub fn records_json(p: &crate::safety::BundlePay) -> Value {
    json!(p.records.iter().map(|r| json!({"script": hx(&r.script), "slot": r.slot, "l": r.l, "f": r.f.to_string(), "w": r.w, "u": r.u.to_string(), "pay": r.pay.to_string()})).collect::<Vec<_>>())
}

pub fn rule_env() -> Env {
    Env { h: 5_000, cap: 1_000_000_000_000 }
}

pub fn rule_pool() -> Pool {
    let mut p = Pool { commitments: 40, balance: 500_000_000_000, ..Pool::default() };
    p.nullifiers.insert(b32("rule-nf", 100));
    p.nullifiers.insert(b32("rule-nf", 101));
    for (t, i, v, from) in [(1u32, 0u32, 3_000_000_000u64, 0u32), (1, 1, 2_000_000_000, 0), (2, 0, 5_000_000_000, 5_001), (3, 0, 700_000_000_000, 0)] {
        p.utxos.insert(op(t, i), Utxo::plain(v, from));
    }
    p
}

enum Step {
    Connect(BlockEnv, Vec<Item>),
    Disconnect,
}

fn chain_json(c: &Chain) -> Value {
    pool_json(&c.pool)
}

fn item_json(i: &Item) -> Value {
    match i {
        Item::Leaf { txid, transfer } => {
            let b = view_json(&BView { txid: *txid, tree: sub(1, 0, 0), transfers: vec![transfer.clone()] });
            json!({"leaf": {"txid": b["txid"], "transfer": b["transfers"][0]}})
        }
        Item::Bundle(b) => json!({"bundle": view_json(b)}),
    }
}

/// A block at height `h` under the rule environment's cap (10,000 YEC).
fn benv(h: u32) -> BlockEnv {
    BlockEnv { h, cap: rule_env().cap }
}

/// Block sequences since 0.6.0 (free movement): what a block of leaf transfers and
/// bundles does to the pool with no window, no queue and no freeze.
fn block_sequences() -> Vec<(&'static str, Chain, Vec<Step>)> {
    use Step::*;
    let g = 1_000_000_000u64;
    let start = || Chain { pool: rule_pool() };
    let leaf = |n: u32, t: TView| Item::Leaf { txid: b32("block-leaf", n), transfer: t };
    let lfee = BASE_FEE + LEAF_PROOF_FEE;
    let lt = |t: TView| TView { fee: lfee, ..t };
    let bal = rule_pool().balance;
    let room = rule_env().cap - bal;
    // After the bundle of the sequence's second block (one applied fee), the withdrawal
    // that leaves exactly the room a 7,000 YEC leaf deposit needs.
    let w = 700 * g - room - BASE_FEE - 2 * lfee;
    vec![
        // SPEC-226: no per-withdrawal maximum. The whole pool leaves in one leaf, and the
        // output is spent by a deposit in the next block.
        ("whole-pool-withdrawn-by-one-leaf-and-spent-next-block", start(), vec![
            Connect(benv(5_000), vec![leaf(1, lt(wd(1, 2, &[bal - lfee])))]),
            Connect(benv(5_001), vec![Item::Bundle(BView { txid: b32("block-bundle", 1), tree: sub(1, 0, 0),
                transfers: vec![TView { vb_in: bal - lfee, vin: vec![InView { prevout: Outpoint { txid: b32("block-leaf", 1), index: 0 }, sig_ok: true }], ..tv(3, 4, 0) }] })]),
        ]),
        // A bundled withdrawal of any amount the pool holds is applied (to 0.5.5 one above K failed its bundle).
        ("bundled-withdrawal-of-any-amount-is-applied", start(), vec![
            Connect(benv(5_000), vec![Item::Bundle(BView { txid: b32("block-bundle", 2), tree: sub(2, 0, 0), transfers: vec![tv(1, 2, 0), wd(3, 4, &[400 * g, 99 * g])] })]),
            Connect(benv(5_000), vec![Item::Bundle(BView { txid: b32("block-bundle", 3), tree: sub(2, 0, 0), transfers: vec![tv(5, 6, 0), wd(7, 8, &[g / 2])] })]),
        ]),
        // One zatoshi more than the pool holds: the turnstile, in a leaf and in a bundle.
        ("withdrawal-above-the-balance-is-invalid", start(), vec![
            Connect(benv(5_000), vec![leaf(2, lt(wd(1, 2, &[bal - lfee + 1])))]),
            Connect(benv(5_000), vec![Item::Bundle(BView { txid: b32("block-bundle", 4), tree: sub(2, 0, 0), transfers: vec![tv(1, 2, 0), wd(3, 4, &[bal - 2 * BASE_FEE + 1])] })]),
            Connect(benv(5_000), vec![Item::Bundle(BView { txid: b32("block-bundle", 5), tree: sub(2, 0, 0), transfers: vec![tv(1, 2, 0), wd(3, 4, &[bal - 2 * BASE_FEE])] })]),
        ]),
        // The exact state restored by every disconnect: B, the nullifiers, the tree length, the outputs.
        ("state-restored-on-disconnect", start(), vec![
            Connect(benv(5_000), vec![leaf(3, lt(wd(1, 2, &[g / 2])))]),
            Connect(benv(5_001), vec![leaf(4, lt(wd(3, 4, &[g]))), Item::Bundle(BView { txid: b32("block-bundle", 6), tree: sub(1, 0, 0), transfers: vec![dep(5, 6, 4 * g, &[(1, 0, true), (1, 1, true)], &[g])] })]),
            Disconnect,
            Disconnect,
            Connect(benv(5_000), vec![leaf(5, lt(wd(5, 6, &[g / 4])))]),
        ]),
        // The cap reads the balance as the block's earlier transfers left it (B_0 - D): a
        // leaf deposit past the cap is invalid, a bundled one is skipped, and a withdrawal
        // earlier in the block makes room.
        ("cap-and-the-running-debit", start(), vec![
            Connect(benv(5_000), vec![leaf(6, lt(TView { vb_in: 700 * g, vin: vec![InView { prevout: op(3, 0), sig_ok: true }], vout: vec![], ..tv(1, 2, 0) }))]),
            Connect(benv(5_000), vec![Item::Bundle(BView { txid: b32("block-bundle", 7), tree: sub(2, 0, 0), transfers: vec![dep(1, 2, 700 * g, &[(3, 0, true)], &[]), tv(3, 4, 0)] })]),
            Connect(benv(5_000), vec![leaf(7, lt(wd(5, 6, &[w - 1]))), leaf(8, lt(TView { vb_in: 700 * g, vin: vec![InView { prevout: op(3, 0), sig_ok: true }], vout: vec![], ..tv(7, 8, 0) }))]),
            Connect(benv(5_000), vec![leaf(9, lt(wd(5, 6, &[w]))), leaf(10, lt(TView { vb_in: 700 * g, vin: vec![InView { prevout: op(3, 0), sig_ok: true }], vout: vec![], ..tv(7, 8, 0) }))]),
        ]),
    ]
}

/// §7.9 rules 1b and 1c (SPEC-219, SPEC-220) as the model sees a leaf transfer.
fn leaf_cases() -> Vec<(&'static str, TView)> {
    let g = 1_000_000_000u64;
    let lfee = BASE_FEE + LEAF_PROOF_FEE;
    let lt = |t: TView| TView { fee: lfee, ..t };
    vec![
        ("withdrawal-outputs-sum-to-the-value-balance", lt(wd(1, 2, &[2 * g, g]))),
        ("withdrawal-outputs-one-zatoshi-short", lt(TView { vb_out: 3 * g, vout: vec![2 * g, g - 1], ..tv(1, 2, 0) })),
        ("withdrawal-outputs-one-zatoshi-over", lt(TView { vb_out: 3 * g, vout: vec![2 * g, g + 1], ..tv(1, 2, 0) })),
        ("withdrawal-without-an-output", lt(TView { vb_out: 3 * g, vout: vec![], ..tv(1, 2, 0) })),
        ("withdrawal-with-a-transparent-input", lt(TView { vb_out: 3 * g, vin: vec![InView { prevout: op(1, 0), sig_ok: true }], vout: vec![3 * g], ..tv(1, 2, 0) })),
        ("transfer-without-value-balance-has-no-output", lt(TView { vout: vec![1], ..tv(1, 2, 0) })),
        ("deposit-inputs-are-outputs-plus-the-deposit", lt(dep(1, 2, 4 * g, &[(1, 0, true), (1, 1, true)], &[g]))),
        ("deposit-change-one-zatoshi-short", lt(dep(1, 2, 4 * g, &[(1, 0, true), (1, 1, true)], &[g - 1]))),
        ("deposit-change-one-zatoshi-over", lt(dep(1, 2, 4 * g, &[(1, 0, true), (1, 1, true)], &[g + 1]))),
        ("deposit-below-the-fee-cannot-take-the-difference", lt(TView { vb_in: 1, vin: vec![InView { prevout: op(1, 0), sig_ok: true }], vout: vec![3 * g + lfee - 1], ..tv(1, 2, 0) })),
        ("deposit-below-the-fee-pays-its-fee-from-the-pool", lt(dep(1, 2, 1, &[(1, 0, true)], &[3 * g - 1]))),
        ("deposit-of-a-spent-nullifier-is-invalid", lt(dep(100, 2, 3 * g, &[(1, 0, true)], &[]))),
    ]
}

/// SPEC-235: the cases of §15.6 S2 and B6's coin rule, each `(name, pool, bundle, made_by)`.
fn s2_cases() -> Vec<(&'static str, Pool, BView, Option<Value>)> {
    let g = 1_000_000_000u64;
    let env = rule_env();
    let p2pkh = |n: u32| [&[0x76u8, 0xa9, 0x14][..], &b32("s2-key", n)[..20], &[0x88, 0xac]].concat();
    let op_return = vec![0x6a, 0x01, 0x00];
    let lfee = BASE_FEE + LEAF_PROOF_FEE;
    let made = |items: Vec<Item>| -> (Pool, Value) {
        let mut c = Chain { pool: rule_pool() };
        let be = benv(env.h - 1);
        connect_block(&mut c, &be, &items).expect("the creating block is valid");
        (c.pool, json!({"pool": pool_json(&rule_pool()), "env": {"h": be.h, "cap": be.cap.to_string()}, "items": items.iter().map(item_json).collect::<Vec<_>>()}))
    };
    let leaf_out = |n: u32, outs: Vec<(u64, Vec<u8>)>| Item::Leaf { txid: b32("s2-leaf", n), transfer: TView {
        fee: lfee, vb_out: outs.iter().map(|o| o.0).sum(), vout: outs.iter().map(|o| o.0).collect(), vout_scripts: outs.into_iter().map(|o| o.1).collect(), ..tv(60 + 2 * n, 61 + 2 * n, 0) } };
    let from = |tag: &str, n: u32, i: u32| InView { prevout: Outpoint { txid: b32(tag, n), index: i }, sig_ok: true };
    let spend = |a: u32, vb_in: u64, ins: Vec<InView>| TView { vb_in, vin: ins, ..tv(a, a + 1, 0) };
    let bv = |n: u32, t: Vec<TView>| BView { txid: b32("s2-bundle", n), tree: sub(t.len() as u8, 0, 0), transfers: t };
    // A pool with the coins of the other cases: a P2SH coin, coinbase coins mature and immature,
    // a coin of the block itself.
    let coins = |extra: &[(u32, Utxo)]| {
        let mut p = rule_pool();
        for (t, u) in extra {
            p.utxos.insert(op(*t, 0), *u);
        }
        p
    };
    let p2sh = Utxo { deposit_ok: false, ..Utxo::plain(3 * g, 0) };
    let p2sh_big = Utxo { deposit_ok: false, ..Utxo::plain(700 * g, 0) };
    let cb_mature = Utxo { coinbase: true, ..Utxo::plain(3 * g, 4_000) };
    let cb_immature = Utxo { coinbase: true, ..Utxo::plain(3 * g, env.h + 1) };
    let same_block = Utxo { height: Some(env.h), ..Utxo::plain(3 * g, env.h) };
    let (p1, m1) = made(vec![leaf_out(1, vec![(g, op_return.clone()), (g, p2pkh(1))])]);
    let (p2, m2) = made(vec![leaf_out(2, vec![(g, vec![0x51; MAX_SCRIPT_SIZE + 1]), (g, p2pkh(2))])]);
    let (p3, m3) = made(vec![leaf_out(3, vec![(g, vec![0x51; MAX_SCRIPT_SIZE]), (g, p2pkh(3))])]);
    let (p4, m4) = made(vec![Item::Bundle(BView { txid: b32("s2-made-bundle", 4), tree: sub(1, 0, 0), transfers: vec![TView {
        vb_out: 2 * g, vout: vec![g, g], vout_scripts: vec![op_return.clone(), p2pkh(4)], ..tv(70, 71, 0) }] })]);
    vec![
        ("deposit-of-an-op-return-output-is-skipped", p1, bv(1, vec![spend(1, g, vec![from("s2-leaf", 1, 0)]), spend(3, g, vec![from("s2-leaf", 1, 1)])]), Some(m1)),
        ("deposit-of-an-output-longer-than-10000-bytes-is-skipped", p2, bv(2, vec![spend(1, g, vec![from("s2-leaf", 2, 0)]), spend(3, g, vec![from("s2-leaf", 2, 1)])]), Some(m2)),
        ("deposit-of-a-10000-byte-output-is-a-coin-of-another-kind-invalid", p3, bv(3, vec![spend(3, g, vec![from("s2-leaf", 3, 1)]), spend(1, g, vec![from("s2-leaf", 3, 0)])]), Some(m3)),
        ("deposit-of-an-op-return-record-output-of-an-earlier-bundle-is-skipped", p4, bv(4, vec![spend(1, g, vec![from("s2-made-bundle", 4, 0)]), spend(3, g, vec![from("s2-made-bundle", 4, 1)])]), Some(m4)),
        ("deposit-of-a-p2sh-coin-is-invalid", coins(&[(6, p2sh)]), bv(5, vec![tv(3, 4, 0), spend(1, 3 * g, vec![InView { prevout: op(6, 0), sig_ok: true }])]), None),
        ("p2sh-deposit-skipped-by-the-cap-is-a-skip", coins(&[(7, p2sh_big)]), bv(6, vec![spend(1, 700 * g, vec![InView { prevout: op(7, 0), sig_ok: true }]), tv(3, 4, 0)]), None),
        ("p2sh-deposit-skipped-by-a-spent-nullifier-is-a-skip", coins(&[(6, p2sh)]), bv(7, vec![TView { vb_in: 3 * g, vin: vec![InView { prevout: op(6, 0), sig_ok: true }], ..tv(100, 2, 0) }, tv(3, 4, 0)]), None),
        ("deposit-of-a-mature-coinbase-coin-is-skipped", coins(&[(8, cb_mature)]), bv(8, vec![spend(1, 3 * g, vec![InView { prevout: op(8, 0), sig_ok: true }]), tv(3, 4, 0)]), None),
        ("deposit-of-an-immature-coinbase-coin-is-skipped", coins(&[(9, cb_immature)]), bv(9, vec![spend(1, 3 * g, vec![InView { prevout: op(9, 0), sig_ok: true }]), tv(3, 4, 0)]), None),
        ("deposit-of-a-coin-of-the-same-block-is-skipped", coins(&[(10, same_block)]), bv(10, vec![spend(1, 3 * g, vec![InView { prevout: op(10, 0), sig_ok: true }]), tv(3, 4, 0)]), None),
    ]
}

pub fn v_bundle_rules() -> Value {
    let mut out = Vec::new();
    let env = rule_env();
    // 0.4.9's `(count, share)` lists read as sub-bundles, claimed when the share was
    // not 0, under one unclaimed merge (since 0.5.0 the record carries no share).
    let b = |n: u32, hosts: &[(u8, u16)], t: Vec<TView>| {
        let subs: Vec<Node> = hosts.iter().enumerate().map(|(i, &(c, sh))| sub(c, sh, 40 + i as u32)).collect();
        BView { txid: b32("bundle-txid", n), tree: if subs.len() == 1 { subs[0].clone() } else { Node::merge(subs) }, transfers: t }
    };
    let g = 1_000_000_000u64; // 10 YEC
    let base = rule_pool;
    let poor = || Pool { balance: 150_000, ..rule_pool() };
    let cases: Vec<(&str, Pool, BView)> = vec![
        ("all-applied", base(), b(1, &[(2, 500), (1, 250)], vec![tv(1, 2, 0), tv(3, 4, 1), tv(5, 6, 3)])),
        ("nullifier-spent-on-chain-is-skipped", base(), b(2, &[(3, 500)], vec![tv(1, 2, 0), tv(100, 7, 2), tv(8, 101, 3)])),
        ("nullifier-spent-earlier-in-the-bundle-is-skipped", base(), b(3, &[(2, 500), (2, 500)], vec![tv(1, 2, 0), tv(3, 4, 0), tv(2, 9, 3), tv(1, 2, 0)])),
        ("host-of-skipped-transfers-earns-nothing", base(), b(4, &[(1, 100), (2, 500)], vec![tv(1, 2, 1), tv(100, 3, 3), tv(4, 101, 3)])),
        ("skipped-withdrawal-creates-no-output", base(), b(5, &[(2, 300)], vec![wd(100, 1, &[2 * g, g]), wd(2, 3, &[g])])),
        ("deposit-applied-with-change", base(), b(6, &[(1, 0)], vec![dep(1, 2, 4 * g, &[(1, 0, true), (1, 1, true)], &[g])])),
        ("deposit-input-missing-is-skipped", base(), b(7, &[(2, 0)], vec![dep(1, 2, 3 * g, &[(9, 0, true)], &[]), tv(3, 4, 0)])),
        ("deposit-input-not-yet-spendable-is-skipped", base(), b(8, &[(2, 0)], vec![dep(1, 2, 5 * g, &[(2, 0, true)], &[]), tv(3, 4, 0)])),
        ("two-deposits-of-one-input-second-skipped", base(), b(10, &[(2, 10)], vec![dep(1, 2, 3 * g, &[(1, 0, true)], &[]), dep(3, 4, 3 * g, &[(1, 0, true)], &[])])),
        ("deposit-above-the-value-cap-is-skipped", base(), b(11, &[(2, 10)], vec![dep(1, 2, 700 * g, &[(3, 0, true)], &[]), tv(3, 4, 0)])),
        ("deposit-skipped-by-nullifier-keeps-its-input", base(), b(12, &[(2, 10)], vec![dep(100, 2, 3 * g, &[(1, 0, true)], &[]), tv(3, 4, 0)])),
        ("bad-signature-behind-a-skip-is-not-evaluated", base(), b(13, &[(2, 10)], vec![dep(100, 2, 3 * g, &[(1, 0, false)], &[]), tv(3, 4, 0)])),
        ("withdrawals-of-every-size-are-applied", base(), b(14, &[(4, 500)], vec![wd(1, 2, &[g]), wd(3, 4, &[g / 2, g / 2]), wd(5, 6, &[2 * g]), wd(7, 8, &[g, g, g])])),
        ("large-withdrawal-is-spendable-at-once", base(), b(15, &[(1, 0)], vec![wd(1, 2, &[400 * g])])),
        ("deposit-above-the-cap-then-one-that-fits", base(), b(9, &[(2, 10)], vec![dep(1, 2, 700 * g, &[(3, 0, true)], &[]), dep(3, 4, 4 * g, &[(1, 0, true), (1, 1, true)], &[g])])),
        ("bad-signature-behind-the-cap-is-not-evaluated", base(), b(25, &[(2, 10)], vec![dep(1, 2, 700 * g, &[(3, 0, false)], &[]), tv(3, 4, 0)])),
        ("no-transfer-applied", base(), b(16, &[(2, 500)], vec![tv(100, 1, 0), tv(2, 101, 0)])),
        ("only-a-skipped-deposit", base(), b(17, &[(1, 0)], vec![dep(1, 2, 3 * g, &[(9, 0, true)], &[])])),
        ("bad-deposit-signature", base(), b(18, &[(2, 0)], vec![tv(1, 2, 0), dep(3, 4, 3 * g, &[(1, 0, false)], &[])])),
        ("deposit-inputs-do-not-balance", base(), b(19, &[(1, 0)], vec![dep(1, 2, 3 * g, &[(1, 0, true)], &[1])])),
        ("pool-balance-below-zero", poor(), b(20, &[(2, 0)], vec![tv(1, 2, 0), tv(3, 4, 0)])),
        // Since 0.5.4 (§15.1): an output of value 0 is an output; it is created and has its index.
        ("zero-value-output-is-created", base(), b(24, &[(2, 0)], vec![wd(1, 2, &[g, 0]), wd(3, 4, &[g])])),
    ];
    let connect_vector = |name: &str, pool: Pool, view: BView, made_by: Option<Value>| -> Value {
        let mut p = pool.clone();
        let r = connect_bundle(&mut p, &env, &view);
        let result = match &r {
            Ok(c) => {
                let mut q = p.clone();
                disconnect_bundle(&mut q, &c.undo);
                assert_eq!(q, pool, "{name}: disconnect restores the pool");
                json!({"verdicts": c.verdicts.iter().map(|v| format!("{v:?}")).collect::<Vec<_>>(), "fees": c.fees.to_string(), "skipped_fees": c.skipped_fees.to_string(),
                    "pot": c.pay.pot.to_string(), "u_total": c.pay.u_total.to_string(), "records": records_json(&c.pay),
                    "owed": c.pay.owed().to_string(), "miner": (c.fees - c.pay.owed()).to_string(),
                    "undo": {"applied": c.undo.applied, "nullifiers": c.undo.nullifiers.iter().map(|x| hx(x)).collect::<Vec<_>>(), "commitments": c.undo.commitments.to_string(),
                        "spent": c.undo.spent.iter().map(|(o, _)| json!([hx(&o.txid), o.index])).collect::<Vec<_>>(),
                        "created": c.undo.created.iter().map(|o| json!([hx(&o.txid), o.index])).collect::<Vec<_>>()},
                    "pool_after": pool_json(&p)})
            }
            Err(e) => {
                assert_eq!(p, pool);
                json!({"invalid": format!("{e:?}")})
            }
        };
        let mut v = json!({"kind": "connect", "name": name, "env": {"h": env.h, "cap": env.cap.to_string()},
            "pool": pool_json(&pool), "bundle": view_json(&view), "result": result});
        if let Some(m) = made_by {
            v["made_by"] = m;
        }
        v
    };
    for (name, pool, view) in cases {
        out.push(connect_vector(name, pool, view, None));
    }
    // Leaf transfers (0.6.0: §7.9 rules 1b and 1c, SPEC-219, SPEC-220).
    for (name, t) in leaf_cases() {
        let pool = rule_pool();
        let mut p = pool.clone();
        let txid = b32("leaf-txid", out.len() as u32);
        let r = connect_leaf(&mut p, &env, txid, &t);
        let view = view_json(&BView { txid, tree: sub(1, 0, 0), transfers: vec![t.clone()] });
        let result = match &r {
            Ok(c) => json!({"fees": c.fees.to_string(), "pool_after": pool_json(&p)}),
            Err(e) => {
                assert_eq!(p, pool);
                json!({"invalid": format!("{e:?}")})
            }
        };
        out.push(json!({"kind": "leaf-connect", "name": name, "env": {"h": env.h, "cap": env.cap.to_string()},
            "pool": pool_json(&pool), "txid": view["txid"], "transfer": view["transfers"][0], "result": result}));
    }
    // Block sequences (0.6.0): withdrawals of any amount, the turnstile, undo, the cap
    // against the block's running debit.
    for (name, start, steps) in block_sequences() {
        let mut ch = start.clone();
        let mut undos: Vec<BlockUndo> = Vec::new();
        let mut js = Vec::new();
        for st in &steps {
            match st {
                Step::Connect(be, items) => {
                    let r = connect_block(&mut ch, be, items);
                    let result = match r {
                        Ok((u, c)) => {
                            let j = json!({"running_debit": c.debit.to_string(), "fees": c.fees.to_string(), "skipped_fees": c.skipped_fees.to_string(),
                                "undo": {"balance": u.balance.to_string()},
                                "chain_after": chain_json(&ch)});
                            undos.push(u);
                            j
                        }
                        Err(e) => json!({"invalid": format!("{e:?}"), "chain_after": chain_json(&ch)}),
                    };
                    js.push(json!({"op": "connect", "env": {"h": be.h, "cap": be.cap.to_string()},
                        "items": items.iter().map(item_json).collect::<Vec<_>>(), "result": result}));
                }
                Step::Disconnect => {
                    disconnect_block(&mut ch, &undos.pop().unwrap());
                    js.push(json!({"op": "disconnect", "result": {"chain_after": chain_json(&ch)}}));
                }
            }
        }
        while let Some(u) = undos.pop() {
            disconnect_block(&mut ch, &u);
        }
        assert_eq!(ch, start, "{name}: disconnecting every block restores the start");
        out.push(json!({"kind": "block-sequence", "name": name, "start": chain_json(&start), "steps": js}));
    }
    // Block weight (16.2).
    let t = |kind, bytes, proofs: &[u64]| TxWeight { kind, bytes, proofs: proofs.to_vec() };
    use TxKind::*;
    let leafp = [540_000u64, 590_000];
    let bp = [729_088u64, 1_058_816];
    for (name, overhead, txs) in [
        // 0.3.4 (SPEC-132): the bundle's bytes lowered from 1,000,000 so that it stays within
        // W5 under the derived LEAF_RESERVE; the vector keeps its purpose.
        ("one-bundle-and-one-leaf", 2_000u64, vec![t(Bundle, 800_000, &bp), t(Leaf, 3_600, &leafp)]),
        ("bundles-at-the-limit", 0, vec![t(Bundle, BLOCK_WEIGHT_MAX - LEAF_RESERVE - bp[0] - bp[1], &bp)]),
        ("bundles-one-byte-into-the-reserve", 0, vec![t(Bundle, BLOCK_WEIGHT_MAX - LEAF_RESERVE - bp[0] - bp[1] + 1, &bp)]),
        ("two-bundles-in-the-reserve", 0, vec![t(Bundle, 100_000, &bp), t(Bundle, 100_000, &bp)]),
        ("leaf-at-the-reserve", 0, vec![t(Leaf, LEAF_RESERVE - leafp[0] - leafp[1], &leafp)]),
        ("leaf-above-the-reserve", 0, vec![t(Leaf, LEAF_RESERVE - leafp[0] - leafp[1] + 1, &leafp)]),
        ("three-leaves", 80, vec![t(Leaf, 3_600, &leafp), t(Leaf, 3_600, &leafp), t(Leaf, 3_600, &leafp)]),
        ("four-leaves", 80, vec![t(Leaf, 300, &leafp), t(Leaf, 300, &leafp), t(Leaf, 300, &leafp), t(Leaf, 300, &leafp)]),
        ("proof-at-the-limit", 0, vec![t(Bundle, 1_000, &[PROOF_BYTES_MAX, 100_000])]),
        ("proof-above-the-limit", 0, vec![t(Bundle, 1_000, &[PROOF_BYTES_MAX + 1, 100_000])]),
        ("block-bytes-above-the-limit", 1, vec![t(Other, BLOCK_BYTES_MAX, &[])]),
        ("other-transactions-fill-the-rest", 0, vec![t(Bundle, 500_000, &bp), t(Other, 1_500_000, &[]), t(Leaf, 0, &[100_000, 112_096])]),
        ("weight-above-the-limit", 0, vec![t(Bundle, 500_000, &bp), t(Other, 1_500_000, &[]), t(Leaf, 0, &[100_000, 112_097])]),
        // 0.3.1 (W-1, SPEC-104): bundles keep LEAF_BYTES_RESERVE of block bytes free. Since
        // 0.3.4 with bundle proofs of 300,000 bytes (400,000 under 0.3.3), so that the bundles
        // stay within W5's weight and the byte rule is the one tested; since 0.5.2 (W5 2,444,000) 200,000.
        ("bundles-take-the-leaf-byte-room", 0, vec![t(Bundle, 1_990_000, &[200_000, 200_000])]),
        ("bundles-at-the-byte-reserve-and-a-leaf", 0, vec![t(Bundle, BLOCK_BYTES_MAX - LEAF_BYTES_RESERVE, &[200_000, 200_000]), t(Leaf, LEAF_BYTES_RESERVE, &leafp)]),
        ("bundles-one-byte-into-the-byte-reserve", 0, vec![t(Bundle, BLOCK_BYTES_MAX - LEAF_BYTES_RESERVE + 1, &[200_000, 200_000])]),
        ("leaf-bytes-above-the-byte-reserve", 0, vec![t(Leaf, LEAF_BYTES_RESERVE + 1, &[100_000, 100_000])]),
        // 0.3.1 (W-2): a recursion claim counts with the bundles under W5, not under W4.
        ("recursion-claim-with-a-full-length-proof", 0, vec![t(RecursionClaim, 200, &[PROOF_BYTES_MAX])]),
        ("recursion-claim-beside-bundles-at-the-limit", 0, vec![t(Bundle, BLOCK_WEIGHT_MAX - LEAF_RESERVE - bp[0] - bp[1] - 1_200, &bp), t(RecursionClaim, 200, &[1_000])]),
        ("recursion-claim-takes-bundles-over-the-limit", 0, vec![t(Bundle, BLOCK_WEIGHT_MAX - LEAF_RESERVE - bp[0] - bp[1] - 1_200, &bp), t(RecursionClaim, 201, &[1_000])]),
    ] {
        out.push(json!({"kind": "weight", "name": name, "overhead": overhead,
            "txs": txs.iter().map(|x| json!({"kind": format!("{:?}", x.kind), "bytes": x.bytes, "proofs": x.proofs})).collect::<Vec<_>>(),
            "result": match check_block_weight(overhead, &txs) { Ok(()) => "ok".to_string(), Err(e) => format!("{e:?}") }}));
    }
    // 0.3.4 (SPEC-132): W4's limits derived from the leaf rows. A leaf transfer of the
    // largest size passes, one byte more fails, and the 0.3.3 constant refuses real leaves.
    let maxp = [LEAF_PROOF_MAX_A, LEAF_PROOF_MAX_B];
    for (name, txs) in [
        ("max-size-leaf", vec![t(Leaf, LEAF_BYTES_RESERVE, &maxp)]),
        ("max-size-leaf-beside-bundles-at-the-limit", vec![t(Bundle, BLOCK_WEIGHT_MAX - LEAF_RESERVE - bp[0] - bp[1], &bp), t(Leaf, LEAF_BYTES_RESERVE, &maxp)]),
        ("leaf-proof-a-one-byte-more", vec![t(Leaf, LEAF_BYTES_RESERVE, &[LEAF_PROOF_MAX_A + 1, LEAF_PROOF_MAX_B])]),
        ("leaf-proof-b-one-byte-more", vec![t(Leaf, LEAF_BYTES_RESERVE, &[LEAF_PROOF_MAX_A, LEAF_PROOF_MAX_B + 1])]),
        ("leaf-bytes-one-byte-more", vec![t(Leaf, LEAF_BYTES_RESERVE + 1, &maxp)]),
        ("measured-pair-referee-600340-583680", vec![t(Leaf, LEAF_BYTES_RESERVE, &[600_340, 583_680])]),
        ("measured-pair-a-row-8-692504-583680", vec![t(Leaf, LEAF_BYTES_RESERVE, &[692_504, 583_680])]),
        // 0.4 (SPEC-140): profile Y's leaves. System A's row 8 at 80-byte salts (measured
        // 692,504 plus the counted 11,648), system B at 96-byte salts, route S and the
        // 2^18 leaf: measured-plus-deltas 666,112 and the calculator's 679,687.
        ("profile-y-a-704152-b-measured-plus-deltas-666112", vec![t(Leaf, LEAF_BYTES_RESERVE, &[704_152, 666_112])]),
        ("profile-y-a-704152-b-calculator-679687", vec![t(Leaf, LEAF_BYTES_RESERVE, &[704_152, 679_687])]),
        // 0.5.2 (SPEC-214): the measured leaves at the revision-9 rows: A row 8 (638,196) and
        // B at 192 queries (T1b 766,192, the largest; the cat1t,blake3 fixture 758,800).
        ("measured-0-5-2-a-638196-b-766192", vec![t(Leaf, LEAF_BYTES_RESERVE, &[638_196, 766_192])]),
        ("measured-0-5-2-a-638196-b-fixture-758800", vec![t(Leaf, LEAF_BYTES_RESERVE, &[638_196, 758_800])]),
        ("claim-a-at-the-limit", vec![t(ClaimA, LEAF_BYTES_RESERVE, &[LEAF_PROOF_MAX_A])]),
        ("claim-b-at-the-limit", vec![t(ClaimB, LEAF_BYTES_RESERVE, &[LEAF_PROOF_MAX_B])]),
        ("claim-b-with-a-proof-of-system-a-length", vec![t(ClaimB, LEAF_BYTES_RESERVE, &[LEAF_PROOF_MAX_A])]),
    ] {
        out.push(json!({"kind": "leaf-size", "name": name, "overhead": 0, "leaf_proof_max_a": LEAF_PROOF_MAX_A, "leaf_proof_max_b": LEAF_PROOF_MAX_B,
            "leaf_bytes_reserve": LEAF_BYTES_RESERVE, "leaf_reserve": LEAF_RESERVE, "leaf_reserve_0_3_3": LEAF_RESERVE_0_3_3,
            "txs": txs.iter().map(|x| json!({"kind": format!("{:?}", x.kind), "bytes": x.bytes, "proofs": x.proofs})).collect::<Vec<_>>(),
            "result": match check_block_weight(0, &txs) { Ok(()) => "ok".to_string(), Err(e) => format!("{e:?}") },
            "result_0_3_3": match check_block_weight_with(0, &txs, LeafLimits::v0_3_3()) { Ok(()) => "ok".to_string(), Err(e) => format!("{e:?}") },
            "leaf_reserve_0_3_4": LeafLimits::v0_3_4().reserve,
            "result_0_3_4": match check_block_weight_with(0, &txs, LeafLimits::v0_3_4()) { Ok(()) => "ok".to_string(), Err(e) => format!("{e:?}") }}));
    }
    // SPEC-235 (§15.6 S2 as ycashd decides it): a provably unspendable output is never a
    // coin (OP_RETURN first, or longer than 10,000 bytes), a bundle's record outputs
    // included; a coinbase coin, mature or not, and a coin of the same block are skipped;
    // a spendable coin of another script kind (P2SH) makes the bundle invalid, unless the
    // deposit is skipped before B6 (S1, S2, S3). `made_by`: the block at h - 1 that created
    // the coins, connected to the rule pool; the vector's pool is the pool it left.
    for (name, pool, view, made_by) in s2_cases() {
        out.push(connect_vector(name, pool, view, made_by));
    }
    bundle_once_vectors(&mut out);
    block_shape_vectors(&mut out);
    file_at("0.6.0", "bundle and leaf node rules since 0.6.0 (free movement): skip rules, value balances, the turnstile and the pool cap, provers' pay, undo data, leaf shapes (SPEC-219, SPEC-220), block sequences; block weight; a bundle mined once (SPEC-234); block shapes, the Merkle-mutation guard before B1b; S2 and the coin rule coin by coin (SPEC-235)", "15.6, 16", out)
}

/// Rule B1b (§15.6, since 0.6.0, SPEC-234): the block's transactions in order
/// (coinbase first, `bundle` false for it and for leaves) and the earlier blocks
/// of the chain that hold transactions of interest, some outside the window.
fn bundle_once_vectors(out: &mut Vec<Value>) {
    let t = |n: u32| b32("bundle-once-txid", n);
    let cb = |h: u32| (b32("bundle-once-coinbase", h), false);
    let (bu, lf) = (|n: u32| (t(n), true), |n: u32| (t(n), false));
    let h = 5_000u32;
    let w = BUNDLE_ONCE_WINDOW;
    let cases: Vec<(&str, u32, Vec<(B32, bool)>, Vec<(u32, Vec<B32>)>)> = vec![
        ("no-duplicate", h, vec![cb(h), bu(1), lf(2), bu(3)], vec![(h - 1, vec![cb(h - 1).0, t(4)]), (h - 50, vec![t(5)])]),
        ("different-txids-in-the-window", h, vec![cb(h), bu(1), bu(2)], vec![(h - 1, vec![t(3)]), (h - 50, vec![t(4), t(5)]), (h - w, vec![t(6)])]),
        ("same-bundle-twice-in-one-block", h, vec![cb(h), bu(1), bu(1)], vec![]),
        ("same-bundle-three-times-in-one-block", h, vec![cb(h), bu(1), lf(2), bu(1), bu(1)], vec![]),
        ("copy-in-the-block-before", h, vec![cb(h), bu(1)], vec![(h - 1, vec![cb(h - 1).0, t(1)])]),
        ("copy-95-blocks-earlier-at-the-window-edge", h, vec![cb(h), bu(2), bu(1)], vec![(h - w, vec![t(1)])]),
        ("copy-96-blocks-earlier-outside-the-window-b1a-b2-refuse-it", h, vec![cb(h), bu(1)], vec![(h - w - 1, vec![t(1)])]),
        ("copy-above-and-below-the-window-edge", h, vec![cb(h), bu(2), bu(1)], vec![(h - w - 1, vec![t(2)]), (h - w, vec![t(1)])]),
        ("window-clipped-at-height-0-copy-at-0", 40, vec![cb(40), bu(1)], vec![(0, vec![t(1)]), (39, vec![t(2)])]),
        ("window-clipped-at-height-0-no-copy", 40, vec![cb(40), bu(3)], vec![(0, vec![t(1)]), (39, vec![t(2)])]),
        ("height-0-has-no-earlier-block", 0, vec![cb(0), bu(1)], vec![]),
        ("leaf-txid-twice-in-one-block-not-this-rule-the-nullifier-rule-refuses-it", h, vec![cb(h), lf(1), lf(1)], vec![]),
        ("leaf-txid-of-an-earlier-block-not-this-rule", h, vec![cb(h), lf(1)], vec![(h - 1, vec![t(1)])]),
        ("bundle-txid-of-an-earlier-leaf-in-the-block", h, vec![cb(h), lf(1), bu(1)], vec![]),
        ("leaf-after-a-bundle-of-the-same-txid-not-this-rule", h, vec![cb(h), bu(1), lf(1)], vec![]),
        ("bundle-txid-of-a-leaf-in-an-earlier-block", h, vec![cb(h), bu(1)], vec![(h - 10, vec![cb(h - 10).0, t(1)])]),
        ("cross-block-copy-before-an-in-block-copy", h, vec![cb(h), bu(2), bu(1), bu(2)], vec![(h - 10, vec![t(1)])]),
        ("in-block-copy-before-a-cross-block-copy", h, vec![cb(h), bu(2), bu(2), bu(1)], vec![(h - 10, vec![t(1)])]),
        ("copy-in-block-and-across-blocks-at-one-index", h, vec![cb(h), bu(1), bu(1)], vec![(h - 1, vec![t(1)])]),
    ];
    for (name, h, block, chain) in cases {
        let map: std::collections::BTreeMap<u32, Vec<B32>> = chain.iter().cloned().collect();
        let r = bundle_once(h, &block, &map);
        out.push(json!({"kind": "bundle-once", "name": name, "h": h, "window": w,
            "block": block.iter().map(|(x, b)| json!({"txid": hx(x), "bundle": b})).collect::<Vec<_>>(),
            "chain": map.iter().map(|(hh, xs)| json!({"height": hh, "txids": xs.iter().map(|x| hx(x)).collect::<Vec<_>>()})).collect::<Vec<_>>(),
            "result": if r.is_ok() { "ok" } else { "bad-yugen-bundle-duplicate" }, "index": r.err()}));
    }
}

/// The Merkle-mutation guard before rule B1b (§15.6, "Mined once"): transaction lists
/// with a repeated txid, whether the guard flags them, the shortest proper prefix with
/// the same Merkle root, and the class (`valid-shape`, `invalid, hash-level` or
/// `invalid, body-replaceable`). No chain: clause (b) is not exercised here.
fn block_shape_vectors(out: &mut Vec<Value>) {
    let t = |n: u32| b32("block-shape-txid", n);
    let h = 5_000u32;
    let cb = (b32("block-shape-coinbase", h), false);
    let (bu, lf) = (|n: u32| (t(n), true), |n: u32| (t(n), false));
    // T = bu(1), the repeated bundle; X, Y, Z, W = lf(2), lf(3), lf(4), lf(5).
    let cases: Vec<(&str, Vec<(B32, bool)>)> = vec![
        ("control-cb-x-t", vec![cb, lf(2), bu(1)]),
        ("cb-x-t-t-mutated-same-root-as-cb-x-t", vec![cb, lf(2), bu(1), bu(1)]),
        ("cb-t-t-t-mutated-same-root-as-cb-t-t", vec![cb, bu(1), bu(1), bu(1)]),
        ("cb-t-t-not-mutated-b1b-verdict", vec![cb, bu(1), bu(1)]),
        ("cb-t-x-t-not-mutated-b1b-verdict", vec![cb, bu(1), lf(2), bu(1)]),
        ("eight-leaves-last-pair-of-level-1-repeated-mutated", vec![cb, lf(2), lf(3), lf(4), bu(1), lf(5), bu(1), lf(5)]),
        ("seven-leaves-one-short-of-the-mutated-eight-not-mutated-b1b-verdict", vec![cb, lf(2), lf(3), lf(4), bu(1), lf(5), bu(1)]),
        ("eight-leaves-last-pair-swapped-not-mutated-b1b-verdict", vec![cb, lf(2), lf(3), lf(4), bu(1), lf(5), lf(5), bu(1)]),
        ("inner-pair-repeated-not-flagged-by-ycashd-b1b-verdict", vec![cb, lf(2), bu(1), bu(1), lf(3), lf(4)]),
        ("leaf-repeated-at-the-end-mutated-b1b-silent", vec![cb, lf(2), lf(3), lf(3)]),
        ("whole-four-repeated-mutated-no-shorter-list-has-the-root", vec![cb, lf(2), bu(1), lf(3), cb, lf(2), bu(1), lf(3)]),
    ];
    let none = std::collections::BTreeMap::new();
    let tx = |l: &[(B32, bool)]| l.iter().map(|(x, b)| json!({"txid": hx(x), "bundle": b})).collect::<Vec<_>>();
    for (name, block) in cases {
        let ids: Vec<B32> = block.iter().map(|(x, _)| *x).collect();
        let (root, mutated) = merkle_root_mutated(&ids);
        let same = (1..ids.len()).find(|&k| merkle_root_mutated(&ids[..k]).0 == root);
        let (class, reason) = block_shape(h, &block, &none);
        let b1b = bundle_once(h, &block, &none);
        out.push(json!({"kind": "block-shape", "name": name, "h": h, "block": tx(&block),
            "merkle_root": hx(&root), "mutated": mutated, "mutated_every_pair": merkle_mutated_every_pair(&ids),
            "same_root_as": same.map(|k| tx(&block[..k])),
            "b1b": if b1b.is_ok() { "ok" } else { "bad-yugen-bundle-duplicate" }, "b1b_index": b1b.err(),
            "class": class.label(), "reason_ycashd": reason}));
    }
}

// ------------------------------------------------------- host indexes (§17)

pub fn v_host_index() -> Value {
    use crate::hostidx::*;
    let mut out = Vec::new();
    // Slots, from transfers of the transfer vectors' shapes.
    let mut tree = crate::tree::Tree::new();
    let mut islots: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut oent = Vec::new();
    for s in 0..4u32 {
        for shape in [0u32, 1, 8] {
            let b = built(s, shape);
            for j in 0..2usize {
                let pos = tree.append(&b.transfer.cm[j]);
                let t = &b.transfer;
                let is = itag_slot(&t.itag[j], 1, pos, j as u8 + 1, &t.nf[0], &t.iamt[j]);
                let os = otag_slot(&t.otag[j], 1, pos, &t.cm[j], &t.orec[j]);
                if s == 0 {
                    out.push(json!({"kind": "itag-slot", "itag": hx(&t.itag[j]), "count": 1, "position": pos.to_string(), "j": j + 1, "nf_1": hx(&t.nf[0]), "iamt": hx(&t.iamt[j]), "slot": hx(&is)}));
                    out.push(json!({"kind": "otag-slot", "otag": hx(&t.otag[j]), "count": 1, "position": pos.to_string(), "cm": hx(&t.cm[j]), "orec": hx(&t.orec[j]), "slot": hx(&os)}));
                }
                islots.push((pos, is));
                oent.push((t.otag[j].to_vec(), pos, os[9 + 5..].to_vec()));
            }
        }
    }
    // §17.1 since 0.4.4 (SPEC-176, L-1): the incoming slice is every slot in position
    // order, served whole; one request paid three times carries three unrelated tags.
    let (rk, ra) = (b32("slice-k", 0), crate::params::ASSET_YEC);
    let mut paid = Vec::new();
    for i in 0..3u64 {
        let (nf, j, v) = (b32("slice-nf", i as u32), 1 + (i % 2) as u8, u64v("slice-v", i as u32));
        let tag = crate::transfer::itag(&rk, ra, &nf, j);
        let pos = 1_000 + 2 * i;
        islots.push((pos, itag_slot(&tag, 1, pos, j, &nf, &crate::transfer::iamt_xor(&rk, ra, &nf, j, &v.to_le_bytes()))));
        paid.push((tag, pos, v));
    }
    assert!(paid[0].0 != paid[1].0 && paid[1].0 != paid[2].0 && paid[0].0 != paid[2].0);
    islots.sort_by_key(|x| x.0);
    // §17.1 since 0.4.5 (SPEC-184): the slim slice, 14 bytes a slot, is what every
    // wallet downloads; the holder scans it alone and fetches each matched slot.
    let full: Vec<Vec<u8>> = islots.iter().map(|x| x.1.clone()).collect();
    let slim = slim_slice(&full);
    assert_eq!(slim.len(), SLIM_ENTRY * full.len());
    let offsets = slim_scan(&slim, &rk, ra);
    let found: Vec<Value> = offsets.iter().map(|&o| {
        let (pos, sl) = &islots[o as usize];
        let e = &slim[o as usize * SLIM_ENTRY..(o as usize + 1) * SLIM_ENTRY];
        assert!(check_fetched(sl, e, *pos));
        let (nf, j) = (sl[13..45].try_into().unwrap(), sl[12]);
        let v = u64::from_le_bytes(crate::transfer::iamt_xor(&rk, ra, &nf, j, sl[45..53].try_into().unwrap()));
        json!({"offset": o, "position": pos.to_string(), "v": v.to_string()})
    }).collect();
    assert_eq!(found.iter().map(|f| (f["position"].clone(), f["v"].clone())).collect::<Vec<_>>(),
        paid.iter().map(|p| (json!(p.1.to_string()), json!(p.2.to_string()))).collect::<Vec<_>>());
    // m-2 (SPEC-187): slots a host might serve for a matched entry, and whether the wallet accepts them.
    let (o0, o1) = (offsets[0] as usize, offsets[1] as usize);
    let e0 = slim[o0 * SLIM_ENTRY..(o0 + 1) * SLIM_ENTRY].to_vec();
    let mut wrong_nf = islots[o0].1.clone();
    wrong_nf[13] ^= 1;
    let mut wrong_count = islots[o0].1.clone();
    wrong_count[6] = 2;
    let faults: Vec<(&str, Vec<u8>, u64)> = vec![
        ("genuine", islots[o0].1.clone(), islots[o0].0),
        ("another-payment-slot", islots[o1].1.clone(), islots[o0].0),
        ("nf-1-altered", wrong_nf, islots[o0].0),
        ("wrong-position", islots[o0].1.clone(), islots[o0].0 + 1),
        ("count-not-1", wrong_count, islots[o0].0),
    ];
    let fetched: Vec<Value> = faults.iter().map(|(name, sl, pos)| json!({"name": name, "slot": hx(sl), "position": pos.to_string(), "accepted": check_fetched(sl, &e0, *pos)})).collect();
    assert_eq!(fetched.iter().filter(|f| f["accepted"] == json!(true)).count(), 1);
    out.push(json!({"kind": "itag-slice", "slice": 27, "slot_len": ITAG_SLOT, "slots": hx(&islots.iter().flat_map(|x| x.1.clone()).collect::<Vec<u8>>()),
        "request_k": hx(&rk), "asset": ra, "found": found,
        "slim_entry_len": SLIM_ENTRY, "slim": hx(&slim), "slim_hash": hx(&slim_hash(&slim)), "matched_entry": hx(&e0), "fetched": fetched}));
    // S-1 (SPEC-192; yugen-models findings at 0.4.5): every answer of a session,
    // real or cover, is checked by one rule against the slim entry at its index;
    // a failure on any of them gives the same reaction at the same time.
    {
        let react = |r: Reaction| match r {
            Reaction::None => json!({"fault_report": false, "switch_host": false, "when": "none"}),
            Reaction::FaultReportAndSwitch => json!({"fault_report": true, "switch_host": true, "when": "after-session"}),
        };
        let covers: Vec<usize> = (0..islots.len()).filter(|o| !offsets.contains(&(*o as u64))).take(2).collect();
        assert_eq!(covers.len(), 2);
        let picks: Vec<(bool, usize)> = vec![(true, o0), (false, covers[0]), (true, o1), (false, covers[1])];
        let mut cases = Vec::new();
        for (name, bad) in [("all-pass", None), ("real-answer-corrupted", Some(0usize)), ("cover-answer-corrupted", Some(1usize))] {
            let mut answers = Vec::new();
            let mut checks = Vec::new();
            for (n, &(real, o)) in picks.iter().enumerate() {
                let mut sl = islots[o].1.clone();
                if bad == Some(n) {
                    sl[13] ^= 1;
                }
                let e = &slim[o * SLIM_ENTRY..(o + 1) * SLIM_ENTRY];
                let ok = check_fetched(&sl, e, islots[o].0);
                checks.push((AnswerKind::Slot, real, ok));
                answers.push(json!({"real": real, "offset": o, "position": islots[o].0.to_string(), "slim_entry": hx(e), "slot": hx(&sl), "passed": ok}));
            }
            cases.push(json!({"name": name, "answers": answers, "reaction": react(session_reaction(&checks))}));
        }
        assert_eq!(cases[1]["reaction"], cases[2]["reaction"]);
        out.push(json!({"kind": "answer-checks", "slice": 27, "slots": hx(&islots.iter().flat_map(|x| x.1.clone()).collect::<Vec<u8>>()), "cases": cases}));
        let kn = |k: AnswerKind| match k { AnswerKind::Slot => "slot", AnswerKind::Path => "path", AnswerKind::Address => "address" };
        let base = |k: AnswerKind, real: bool| (k, real, true);
        let all: Vec<(AnswerKind, bool, bool)> = vec![base(AnswerKind::Path, true), base(AnswerKind::Path, false), base(AnswerKind::Address, false), base(AnswerKind::Address, true), base(AnswerKind::Slot, false), base(AnswerKind::Slot, true)];
        for (name, fail) in [("none-fails", None), ("real-path-fails", Some(0usize)), ("cover-path-fails", Some(1)), ("cover-address-fails", Some(2)), ("real-address-fails", Some(3)), ("cover-slot-fails", Some(4)), ("real-slot-fails", Some(5))] {
            let a: Vec<(AnswerKind, bool, bool)> = all.iter().enumerate().map(|(n, x)| (x.0, x.1, Some(n) != fail)).collect();
            out.push(json!({"kind": "answer-reaction", "name": name,
                "answers": a.iter().map(|x| json!({"answer": kn(x.0), "real": x.1, "passed": x.2})).collect::<Vec<_>>(), "reaction": react(session_reaction(&a))}));
        }
    }
    // S-5 (SPEC-196; yugen-models findings at 0.4.6): every address answer, real
    // or cover, is checked against the root both hosts publish; a fault on any
    // gives the one reaction; a committed record that does not open closes the
    // need with no reaction a host can see.
    {
        use crate::address::{record_open, record_seal, FullAddress};
        let react = |r: Reaction| match r {
            Reaction::None => json!({"fault_report": false, "switch_host": false, "when": "none"}),
            Reaction::FaultReportAndSwitch => json!({"fault_report": true, "switch_host": true, "when": "after-session"}),
        };
        let addrs: Vec<FullAddress> = (0..4u32).map(|n| {
            let (_, ek) = crate::keys::kem_keypair(&b32("addr-kem-d", n), &b32("addr-kem-z", n));
            FullAddress { network: 2, flags: 0, ek, auth: b32("addr-auth", n), nkc: b48("addr-nkc", n), hosts: (0..n as usize % 3).map(|k| format!("host{k}.example").into_bytes()).collect() }
        }).collect();
        let mut recs: Vec<(B32, Vec<u8>)> = addrs.iter().enumerate().map(|(n, a)| record_seal(a, &crate::address::del_hash(&b32("addr-del", n as u32)))).collect();
        // index 2: its owner's first write is bad (a byte of the sealed address flipped): both hosts commit to it.
        recs[2].1[100] ^= 1;
        let shorts: Vec<B32> = addrs.iter().map(|a| a.short()).collect();
        let leaves: Vec<B32> = recs.iter().map(|(l, r)| addr_leaf(l, r)).collect();
        let (top, paths) = addr_tree(&leaves);
        let prev = b32("addr-locs-prev", 0);
        let appended: Vec<B32> = recs.iter().map(|x| x.0).collect();
        let locs = addr_locs(&prev, &appended);
        let (height, n) = (4096u32 + 16 * 40, recs.len() as u32);
        let root = addr_root(height, n, &top, &locs);
        let entries: Vec<Vec<u8>> = (0..recs.len()).map(|i| addr_entry(&recs[i].0, &recs[i].1, &paths[i])).collect();
        out.push(json!({"kind": "addr-root", "height": height, "n": n, "depth": ADDR_TREE_DEPTH, "record_max": ADDR_RECORD_MAX, "entry_len": ADDR_ENTRY,
            "locs_prev": hx(&prev), "appended": appended.iter().map(|x| hx(x)).collect::<Vec<_>>(), "locs": hx(&locs),
            "leaves": leaves.iter().map(|x| hx(x)).collect::<Vec<_>>(), "top": hx(&top), "root": hx(&root),
            "empty_leaf_is_zero": addr_leaf(&[0u8; 32], &[]) == [0u8; 32]}));
        let flip = |e: &[u8], at: usize| { let mut x = e.to_vec(); x[at] ^= 1; x };
        let cases: Vec<(&str, Vec<(bool, usize, Vec<u8>)>, bool)> = vec![
            ("all-pass", vec![(true, 0, entries[0].clone()), (false, 1, entries[1].clone())], true),
            ("real-answer-corrupted", vec![(true, 0, flip(&entries[0], 34 + 200)), (false, 1, entries[1].clone())], true),
            ("cover-answer-corrupted", vec![(true, 0, entries[0].clone()), (false, 1, flip(&entries[1], 34 + ADDR_RECORD_MAX + 40))], true),
            ("cover-padding-nonzero", vec![(false, 3, flip(&entries[3], ADDR_ENTRY - 32 * ADDR_TREE_DEPTH - 1)), (false, 1, entries[1].clone())], true),
            ("real-committed-record-invalid", vec![(true, 2, entries[2].clone()), (false, 3, entries[3].clone())], true),
            ("hosts-roots-differ", vec![(true, 0, entries[0].clone()), (false, 1, entries[1].clone())], false),
        ];
        let mut reacts = Vec::new();
        for (name, answers, roots_agree) in cases {
            let mut aj = Vec::new();
            let mut checks = Vec::new();
            for (real, i, e) in &answers {
                // the root is the pair's only when both hosts publish the same one
                let passed = if roots_agree { check_addr_answer(e, *i as u32, height, n, &locs, &root) } else { None };
                let want = real.then(|| crate::address::locator(&shorts[*i]));
                let oc = addr_outcome(passed.as_ref(), want.as_ref(), |r| record_open(2, 0, &shorts[*i], r).is_some());
                checks.push((AnswerKind::Address, *real, oc != AddrOutcome::Fault));
                let ocs = match oc { AddrOutcome::Fault => "fault", AddrOutcome::Discarded => "discarded", AddrOutcome::Resolved => "resolved", AddrOutcome::RecordInvalid => "record-invalid" };
                aj.push(json!({"real": real, "index": i, "entry": hx(e), "short": if *real { json!(hx(&shorts[*i])) } else { json!(null) },
                    "passed": passed.is_some(), "opens": passed.as_ref().map_or(false, |p| record_open(2, 0, &shorts[*i], &p.1).is_some()), "outcome": ocs,
                    "retry": *real && oc == AddrOutcome::Fault}));
            }
            let r = session_reaction(&checks);
            reacts.push((name, r));
            out.push(json!({"kind": "addr-answer", "name": name, "height": height, "n": n, "locs": hx(&locs), "root": hx(&root), "roots_agree": roots_agree,
                "answers": aj, "reaction": react(r)}));
        }
        assert_eq!(reacts[1].1, reacts[2].1);
        assert_eq!(reacts[4].1, Reaction::None);
        // S-6 (SPEC-197): a flooded request first in the turn takes one slot a round.
        for (r, m) in [(1usize, 3usize), (2, 2), (2, 3), (3, 2), (4, 2), (1, 1)] {
            let (f, o) = flood_rounds(r, m, SYNC_SLOT_QUERIES);
            let bound = SYNC_SLOT_QUERIES.div_ceil(r + 1);
            let fill = m >= bound;
            assert!(!fill || f == bound);
            out.push(json!({"kind": "flood-rounds", "others": r, "matches_each": m, "count": SYNC_SLOT_QUERIES, "flood_slots": f, "other_slots": o,
                "flood_bound": bound, "others_fill": fill}));
        }
    }
    // S-7 (SPEC-199; yugen-models findings at 0.4.7): a catch-up over several
    // missed boundaries receives the count `n` at each from both hosts and
    // rebuilds the per-boundary chain; one hash over the whole delta differs.
    {
        let locsx: Vec<B32> = (0..9u32).map(|k| b32("catch-loc", k)).collect();
        let h0 = 4096u32 + 16 * 50;
        let mut chain = [0u8; 32];
        for (b, w) in [(0usize, 1usize), (1, 2)] {
            chain = addr_locs(&chain, &locsx[b..w]);
        }
        let (n_prev, prev) = (2u32, chain);
        let cases: Vec<(&str, Vec<u32>, Vec<u32>, usize)> = vec![
            ("one-boundary", vec![4], vec![4], 4),
            ("three-boundaries-one-empty", vec![3, 3, 7], vec![3, 3, 7], 7),
            ("five-boundaries", vec![2, 4, 5, 8, 9], vec![2, 4, 5, 8, 9], 9),
            ("hosts-counts-differ", vec![3, 5, 7], vec![3, 6, 7], 7),
            ("counts-fall", vec![5, 4, 7], vec![5, 4, 7], 7),
        ];
        for (name, ca, cb, upto) in cases {
            let app = &locsx[n_prev as usize..upto];
            let got = addr_catch_up(&prev, n_prev, &ca, &cb, app);
            let mut tbl: Vec<B32> = locsx[..upto].iter().map(|l| addr_leaf(l, &vec![l[0]; 1700])).collect();
            let (top, _) = addr_tree(&tbl);
            let h = h0 + 16 * ca.len() as u32;
            let root = got.as_ref().map(|g| hx(&addr_root(h, upto as u32, &top, g.last().unwrap())));
            let one = addr_locs(&prev, app);
            if ca.len() > 1 && got.is_some() {
                assert_ne!(one, *got.as_ref().unwrap().last().unwrap());
            }
            out.push(json!({"kind": "addr-catch-up", "name": name, "n_prev": n_prev, "locs_prev": hx(&prev), "counts_a": ca, "counts_b": cb,
                "appended": app.iter().map(|x| hx(x)).collect::<Vec<_>>(), "fault": got.is_none(),
                "locs": got.as_ref().map(|g| g.iter().map(|x| hx(x)).collect::<Vec<_>>()), "one_hash_over_delta": hx(&one),
                "height": h, "top": hx(&top), "root": root, "bytes_per_boundary_per_host": 4}));
        }
    }
    // S-8 (SPEC-200): cover indices uniform in [0, n_h); at n_h = 0 no address query at all.
    {
        let draws: Vec<u64> = (0..2u32).map(|k| u64::from_le_bytes(b32("addr-cover-draw", k)[..8].try_into().unwrap())).collect();
        for (name, n, pending) in [("n-zero", 0u32, vec![]), ("n-one-covers", 1, vec![]), ("n-five-one-real", 5, vec![3u64]),
            ("n-large-covers", 1_000_003, vec![]), ("n-full-two-real", 9, vec![8u64, 1, 4])] {
            let q = addr_query_indices(n, &pending, &draws);
            assert!(q.iter().all(|&i| i < n as u64));
            out.push(json!({"kind": "addr-cover-range", "name": name, "n": n, "count": SYNC_ADDR_QUERIES, "pending": pending,
                "draws": draws.iter().map(|x| x.to_string()).collect::<Vec<_>>(), "indices": q, "address_check": n > 0}));
        }
    }
    // M-2 (SPEC-186): a holder of `k` floods the request with outputs whose tag
    // matches (it computes `n_j` itself) but whose commitment is not the one the
    // request derives. Each match spends a slot query; none is ever credited.
    {
        let req = crate::request::PaymentRequest { single_payer: true, network: 2, asset: ra, day: 0, auth: b32("flood-auth", 0), nkc: b48("flood-nkc", 0), k: rk };
        let mut cases = Vec::new();
        for i in 0..3u32 {
            let (nf, j, v) = (b32("flood-nf", i), 1 + (i % 2) as u8, u64v("flood-v", i) % 1_000_000);
            let (note, tag, iamt) = req.pay(&nf, j, v);
            let genuine = i == 0;
            let committed = if genuine { note.cm() } else { b48("flood-committed-cm", i) };
            let slot = itag_slot(&tag, 1, 2_000 + i as u64, j, &nf, &iamt);
            let e = slim_of_slot(&slot);
            assert_eq!(slim_scan(&e, &rk, ra), vec![0]);
            cases.push(json!({"nf_1": hx(&nf), "j": j, "slot": hx(&slot), "slim_entry": hx(&e), "slim_match": true,
                "recomputed_cm": hx(&note.cm()), "committed_cm": hx(&committed), "credited": note.cm() == committed}));
        }
        out.push(json!({"kind": "slot-flood", "request_k": hx(&rk), "asset": ra, "auth_d": hx(&req.auth), "nkc_d": hx(&req.nkc), "cases": cases}));
    }
    for (name, kind, slice, slot_len, tag_len, n, stash, ents) in [("outgoing-tags", KIND_OTAG, 3u32, OTAG_SLOT, 8usize, 8u64, 1u64, &oent)] {
        let t = build_tables(kind, slice, slot_len, tag_len, n, stash, ents).unwrap();
        let mut tags: Vec<&Vec<u8>> = ents.iter().map(|e| &e.0).collect();
        tags.sort();
        tags.dedup();
        let lookups: Vec<Value> = tags.iter().map(|tag| {
            let found = lookup(&t, kind, slice, slot_len, tag);
            assert_eq!(found.len(), ents.iter().filter(|e| &&e.0 == tag).count(), "{name}");
            json!({"tag": hx(tag), "bucket_0": bucket_index(kind, 0, slice, tag, 0, n), "bucket_1": bucket_index(kind, 1, slice, tag, 0, n),
                "overflow_page_0": [bucket_index(kind + 1, 0, slice, tag, 0, n), bucket_index(kind + 1, 1, slice, tag, 0, n)], "slots": found.iter().map(|s| hx(s)).collect::<Vec<_>>()})
        }).collect();
        out.push(json!({"kind": "tag-table", "name": name, "table_kind": kind, "slice": slice, "slot_len": slot_len, "tag_len": tag_len, "buckets": n, "stash": stash,
            "entries": ents.iter().map(|e| json!({"tag": hx(&e.0), "position": e.1.to_string(), "body": hx(&e.2)})).collect::<Vec<_>>(),
            "main": hx(&t.main), "overflow": hx(&t.overflow), "lookups": lookups}));
    }
    // Path records: a tree of 300 leaves has groups 0 to 4; group 4 is partly empty.
    for i in tree.len()..300 {
        tree.append(&b48("path-filler", i as u32));
    }
    for g in 0..5u64 {
        let rec = path_record(&tree, g);
        assert_eq!(rec.len(), PATH_RECORD_LEN);
        let pos = (g * 64 + 7 * g).min(tree.len() - 1);
        assert_eq!(subtree_root_from_record(&rec, pos), tree.node(8, 0));
        out.push(json!({"kind": "path-record", "leaves_in_tree": tree.len().to_string(), "group": g, "record": hx(&rec), "level_8_node": hx(&tree.node(8, 0))}));
    }
    // The bucket beside an on-chain package, and the entry a host serves for it.
    for (s, shape) in [(0u32, 1u32), (1, 2), (2, 7), (3, 1)] {
        let b = built(s, shape);
        for j in 0..2usize {
            if let Some(field) = &b.transfer.pkg[j] {
                let pos = 5_000 + (s * 2) as u64 + j as u64;
                out.push(json!({"kind": "package-bucket", "anchor_height": b.ctx.anchor_height, "epoch": b.ctx.anchor_height / MAILBOX_EPOCH_BLOCKS, "bucket_bits": PKG_BUCKET_BITS,
                    "pkg_field_prefix": hx(&field[..2]), "pkg_bucket": u16::from_le_bytes([field[0], field[1]]), "package_length": field.len() - 2,
                    "cm": hx(&b.transfer.cm[j]), "j": j + 1, "position": pos.to_string(), "entry_hash": hx(&crate::hash::hvar(crate::hash::Dom::PkgHash, &mailbox_entry(&b.transfer.cm[j], j as u8 + 1, pos, &field[2..])))}));
            }
        }
    }
    for n in 0..4u32 {
        let ek = bytes("bucket-ek", n, KEM_EK_LEN);
        let epoch = 27 + n;
        out.push(json!({"kind": "bucket-prefix", "ek": hx(&ek), "epoch": epoch, "mailbox_bucket": crate::address::bucket(&ek, epoch), "pkg_bucket": crate::address::pkg_bucket(&ek, epoch)}));
    }
    // 0.3.1 (SPEC-108): the width on a small network, the bucket at each width, what a receiver fetches.
    for p in [0u64, 127, 128, 255, 256, 4_095, 4_096, 32_767, 32_768, 1_000_000] {
        out.push(json!({"kind": "package-bucket-width", "packages": p.to_string(), "floor": PKG_BUCKET_FLOOR, "packages_per_address": PKG_PACKAGES_PER_ADDRESS, "width": crate::address::pkg_bucket_width(p)}));
    }
    for n in 0..2u32 {
        let ek = bytes("bucket-ek", n, KEM_EK_LEN);
        let epoch = 27 + n;
        out.push(json!({"kind": "package-bucket-narrow", "ek": hx(&ek), "epoch": epoch,
            "by_width": (0..=PKG_BUCKET_BITS).map(|b| crate::address::pkg_bucket_at(&ek, epoch, b)).collect::<Vec<_>>(),
            "fetch": crate::address::pkg_fetch_buckets(&ek, epoch)}));
    }
    // §17.6 (SPEC-142): the DPF's PRG split. Seeds chosen so that the high bits
    // of bytes 64 and 65 vary: only the low bit of each is a control bit.
    let mut shown = 0;
    for n in 0..64u32 {
        let s = b32("dpf-seed", n);
        let g = crate::hash::h_any(crate::hash::Dom::DpfPrg, &[&s]);
        if shown < 4 && (g[64] > 1 || g[65] > 1) && ((g[64] & 1) + (g[65] & 1) == shown % 3) {
            let (sl, sr, tl, tr) = crate::hostidx::dpf_prg(&s);
            out.push(json!({"kind": "dpf-prg", "seed": hx(&s), "g": hx(&g), "s_l": hx(&sl), "s_r": hx(&sr), "t_l": tl, "t_r": tr,
                "convert": hx(&crate::hostidx::dpf_convert(&s))}));
            shown += 1;
        }
    }
    assert_eq!(shown, 4);
    // §17.8 (SPEC-177, L-2): fixed query counts per sync, real or cover; excess carried.
    let cases: [(&str, usize, Vec<u64>); 6] = [
        ("path-none", SYNC_PATH_QUERIES, vec![]),
        ("path-one", SYNC_PATH_QUERIES, vec![41]),
        ("path-duplicates-merged", SYNC_PATH_QUERIES, vec![7, 7, 9, 7]),
        ("path-exactly-full", SYNC_PATH_QUERIES, (100..108).collect()),
        ("path-over-full-carried", SYNC_PATH_QUERIES, (200..211).collect()),
        ("address-over-full-carried", SYNC_ADDR_QUERIES, vec![5, 3, 8]),
    ];
    for (name, count, pending) in cases {
        let (q, carry) = sync_queries(&pending, count);
        assert_eq!(q.len(), count);
        out.push(json!({"kind": "sync-queries", "name": name, "count": count, "pending": pending.iter().map(|x| x.to_string()).collect::<Vec<_>>(),
            "queries": q.iter().map(|x| match x { Query::Real(i) => json!(i.to_string()), Query::Cover => json!("cover") }).collect::<Vec<_>>(),
            "carry": carry.iter().map(|x| x.to_string()).collect::<Vec<_>>()}));
    }
    // §17.8 since 0.4.5 (SPEC-184 to SPEC-186): slot queries, a fixed count per sync,
    // requests served in turn, a flooded request flagged; the window's one database.
    let flood: Vec<(u32, u64)> = (0..20u64).map(|i| (1u32, 3_000 + i)).chain([(2u32, 3_100), (2, 3_101)]).collect();
    // S-3 (SPEC-194): with four other requests the flood still takes one slot; the others share three.
    let flood4: Vec<(u32, u64)> = (0..20u64).map(|i| (1u32, 3_000 + i)).chain([(2u32, 3_100), (3, 3_200), (4, 3_300), (5, 3_400)]).collect();
    let slot_cases: [(&str, Vec<(u32, u64)>); 7] = [
        ("slot-none", vec![]),
        ("slot-one", vec![(1, 41)]),
        ("slot-duplicates-merged", vec![(1, 7), (1, 7), (2, 9)]),
        ("slot-over-full-carried", (0..6u64).map(|i| (1u32, 200 + i)).collect()),
        ("slot-two-requests-in-turn", vec![(1, 10), (1, 11), (1, 12), (2, 20), (1, 13), (2, 21)]),
        ("slot-flooded-request-does-not-delay-another", flood),
        ("slot-flooded-four-others-share-three", flood4),
    ];
    for (name, pending) in slot_cases {
        let (q, carry, flagged) = slot_queries(&pending, SYNC_SLOT_QUERIES);
        assert_eq!(q.len(), SYNC_SLOT_QUERIES);
        out.push(json!({"kind": "slot-queries", "name": name, "count": SYNC_SLOT_QUERIES, "flood_bound": SLOT_FLOOD_BOUND,
            "pending": pending.iter().map(|x| json!({"request": x.0, "index": x.1.to_string()})).collect::<Vec<_>>(),
            "queries": q.iter().map(|x| match x { Query::Real(i) => json!(i.to_string()), Query::Cover => json!("cover") }).collect::<Vec<_>>(),
            "carry": carry.iter().map(|x| json!({"request": x.0, "index": x.1.to_string()})).collect::<Vec<_>>(), "flagged": flagged}));
    }
    // S-3 (SPEC-194): syncs within which every other request's oldest match is served, a flood pending throughout.
    for r in [1u64, 3, 4, 6, 9] {
        let mut pending: Vec<(u32, u64)> = (0..200u64).map(|i| (1u32, 5_000 + i)).chain((0..r).map(|n| (2 + n as u32, 6_000 + n))).collect();
        let mut syncs = 0u64;
        while pending.iter().any(|x| x.0 != 1) {
            pending = slot_queries(&pending, SYNC_SLOT_QUERIES).1;
            syncs += 1;
        }
        let bound = flood_other_wait(r, SYNC_SLOT_QUERIES as u64);
        assert_eq!(syncs, bound);
        out.push(json!({"kind": "flood-wait", "others": r, "count": SYNC_SLOT_QUERIES, "flood_matches": 200, "syncs_until_others_served": syncs, "bound": bound}));
    }
    // S-2 (SPEC-193): dropped matches are recovered by a full restore only.
    for (dropped, act, tip) in [(vec![], 0u32, 40u32), (vec![31u32], 0, 40), (vec![30, 31, 33], 5, 60)] {
        let rec = dropped_recovery(&dropped, act, tip);
        out.push(json!({"kind": "flood-recovery", "dropped_slices": dropped, "activation_slice": act, "tip_slice": tip,
            "recovery": match &rec { None => json!("none"), Some(_) => json!("full-restore") },
            "restore_slices": match &rec { None => json!(null), Some(x) => json!([x.start(), x.end()]) },
            "slot_queries_outside_window": false, "restore_slot_bytes": ITAG_SLOT}));
    }
    for (day, sizes, w, i) in [(40u32, vec![5u64, 0, 7, 3, 9, 1, 4, 6, 2], 4usize, 6u64), (3, vec![4, 2, 8, 5], 2, 0)] {
        let win = slot_window(day);
        assert_eq!(sizes.len() as u32, win.end() - win.start() + 1);
        out.push(json!({"kind": "slot-window", "sync_day": day, "first_slice": win.start(), "last_slice": win.end(), "slice_sizes": sizes.iter().map(|x| x.to_string()).collect::<Vec<_>>(),
            "slice": win.start() + w as u32, "offset": i.to_string(), "index": window_index(&sizes, w, i).to_string(), "domain": sizes.iter().sum::<u64>().to_string()}));
    }
    // §17.8 since 0.4.5 (SPEC-188 to SPEC-191; yugen-models findings P-1 to P-5 at 0.4.4).
    for (name, count, start, during) in [("path-found-during-waits", SYNC_PATH_QUERIES, vec![5u64], vec![9u64, 5]),
        ("slot-found-during-waits", SYNC_SLOT_QUERIES, vec![], vec![30, 31]), ("address-none-at-start", SYNC_ADDR_QUERIES, vec![], vec![4])] {
        let (q, next) = sync_session(&start, &during, count);
        out.push(json!({"kind": "sync-order", "name": name, "order": SESSION_ORDER, "count": count,
            "pending_at_start": start.iter().map(|x| x.to_string()).collect::<Vec<_>>(), "found_during": during.iter().map(|x| x.to_string()).collect::<Vec<_>>(),
            "queries": q.iter().map(|x| match x { Query::Real(i) => json!(i.to_string()), Query::Cover => json!("cover") }).collect::<Vec<_>>(),
            "next_pending": next.iter().map(|x| x.to_string()).collect::<Vec<_>>()}));
    }
    for own in [vec![], vec![11u32], vec![11, 12, 13], vec![11, 12, 13, 14], vec![11, 12, 13, 14, 15, 16]] {
        let (k, rot) = bucket_list_keys(&own, SYNC_ADDR_SLOTS);
        out.push(json!({"kind": "addr-slots", "slots": SYNC_ADDR_SLOTS, "own": own, "lists": k.iter().map(|x| match x { ListKey::Own(a) => json!(a), ListKey::Cover => json!("cover") }).collect::<Vec<_>>(), "rotated": rot}));
    }
    for (msg, ready, draw) in [("mailbox-entry", 4_100u32, 13u32), ("address-record", 4_117, 0), ("transfer", 4_130, 15)] {
        out.push(json!({"kind": "post-session", "message": msg, "in_sync_session": false, "fresh_transport_keys": true, "anonymising_transport": "required",
            "ready_height": ready, "draw": draw, "window": SYNC_PERIOD_BLOCKS, "send_height": ready + draw % SYNC_PERIOD_BLOCKS}));
    }
    for (kind, count, b, expiry_in) in [("path", SYNC_PATH_QUERIES, 0u64, 3u64), ("path", SYNC_PATH_QUERIES, 8, 1), ("path", SYNC_PATH_QUERIES, 57, 9), ("slot", SYNC_SLOT_QUERIES, 9, 2), ("path", SYNC_PATH_QUERIES, 8, 2), ("slot", SYNC_SLOT_QUERIES, 11, 3)] {
        let w = backlog_wait(b, count as u64);
        out.push(json!({"kind": "backlog-delay", "need": kind, "count": count, "backlog": b, "wait_syncs": w, "wait_blocks": w * SYNC_PERIOD_BLOCKS as u64,
            "expiry_in_syncs": expiry_in, "warn": backlog_warn(expiry_in, w)}));
    }
    file_at("0.4.8", "host indexes: tag slots, the incoming slice and its slim layer (0.4.5), outgoing tag tables, path records, package buckets, mailbox entries, the DPF's PRG, fixed query counts per sync (0.4.4), slot queries, their window and flooding (0.4.5), answer checks, flood waits and recovery (0.4.6), address answers under a committed root and the flood's rounds (0.4.7), catch-up over several boundaries and the cover index range (0.4.8)", "17", out)
}

// ------------------------------------------------- bundle mining (0.5.0)

type Applied = Vec<Option<(u64, u64)>>;

/// One block's bundles through §13.3.3: pay per bundle, `P_s` in first-paid
/// order and, since 0.6.0 (SPEC-230), the record run unscaled (`v_s = P_s`).
pub struct BlockPay {
    pub pays: Vec<crate::safety::BundlePay>,
    pub owed: Vec<(Vec<u8>, u64, usize)>,
    /// `v_s` per script of `owed`.
    pub values: Vec<u64>,
    /// The block's applied Yugen fees less the run's values.
    pub miner: u64,
    pub run: Vec<(Vec<u8>, u64)>,
    pub cb_weight: Vec<u64>,
}

pub fn block_pay(bundles: &[(Node, Applied)]) -> BlockPay {
    use crate::safety::*;
    let pays: Vec<BundlePay> = bundles.iter().map(|(t, a)| bundle_pay(t, a)).collect();
    let fees: u64 = pays.iter().map(|p| p.fees).sum();
    let owed = block_owed(&pays);
    let values: Vec<u64> = owed.iter().map(|o| o.1).collect();
    let run = run_of(&owed);
    let cb_weight = coinbase_weight(bundles.len(), &owed, &values);
    let miner = fees - values.iter().sum::<u64>();
    BlockPay { pays, owed, values, miner, run, cb_weight }
}

fn applied_json(a: &[Option<(u64, u64)>]) -> Value {
    json!(a.iter().map(|x| x.map(|(f, cf)| json!([f.to_string(), cf.to_string()])).unwrap_or(Value::Null)).collect::<Vec<_>>())
}

fn block_json(bundles: &[(Node, Applied)], bp: &BlockPay) -> Value {
    json!({"bundles": bundles.iter().map(|(t, a)| json!({"tree": tree_json(t), "applied": applied_json(a)})).collect::<Vec<_>>(),
        "fees": bp.pays.iter().map(|p| p.fees).sum::<u64>().to_string(),
        "owed": bp.owed.iter().map(|o| json!([hx(&o.0), o.1.to_string(), o.2])).collect::<Vec<_>>(),
        "values": bp.values.iter().map(|v| v.to_string()).collect::<Vec<_>>(), "miner_income": bp.miner.to_string(),
        "run": bp.run.iter().map(|(s, v)| json!([hx(s), v.to_string()])).collect::<Vec<_>>(),
        "coinbase_weight": bp.cb_weight})
}

fn cl(class: u8) -> Option<(u64, u64)> {
    Some((BASE_FEE << class, BASE_FEE << class))
}

/// A v2 Yellowback quote tag (workspace `docs/plans/beta4/price-feed.md` §4.3):
/// `0x31 || "YED!" || 0x02 || flags || price u64 || sourceMask u16 || scheme || hash(32)`.
fn quote_tag_v2(scheme: u8, hash: &[u8]) -> Vec<u8> {
    [&[0x31u8, 0x59, 0x45, 0x44, 0x21, 0x02, 0x01][..], &1_234_567u64.to_le_bytes(), &3u16.to_le_bytes(), &[scheme], hash].concat()
}

/// §13.3.12 since 0.5.0 (SPEC-204): the record run is the last `r` transparent
/// outputs of the coinbase; the outputs before it are free.
pub fn v_coinbase() -> Value {
    use crate::safety::check_coinbase;
    let mut out = Vec::new();
    // The tag payee's key hash doubles as a prover's TX_PQPKH key (scheme 2, FN-DSA-512).
    let payee_hash = bytes("tag-payee", 1, 32);
    let payee: Vec<u8> = [&[0x20u8][..], &payee_hash, &[0x52, 0xc2]].concat();
    let miner = payee.clone();
    let ydf = [&[0xa9u8, 0x14][..], &bytes("ydf", 1, 20), &[0x87]].concat();
    let pool = pqpkh(60, 2);
    let s = |n: usize, script: Vec<u8>| Node::sub(n as u8, script);
    // Two bundles: records name the tag payee (= the miner), the YDF script, the
    // pool-fee script, a fresh prover; the fresh prover is paid in both bundles.
    let bundles: Vec<(Node, Applied)> = vec![
        (Node::merge_with(vec![s(2, payee.clone()), s(2, pqpkh(61, 1))], ydf.clone()), vec![cl(1), cl(1), cl(0), cl(0)]),
        (Node::merge_with(vec![s(1, pool.clone()), s(1, pqpkh(61, 1))], p2pkh(62)), vec![cl(2), cl(0)]),
    ];
    let bp = block_pay(&bundles);
    assert_eq!(bp.run.len(), 5);
    let mut v = block_json(&bundles, &bp);
    v["kind"] = json!("coinbase-run");
    v["name"] = json!("two-bundles-scripts-coincide-with-the-head");
    out.push(v);
    let run: Vec<(u64, Vec<u8>)> = bp.run.iter().map(|(s, v)| (*v, s.clone())).collect();
    let height_push = [&[0x03u8][..], &3_200_000u32.to_le_bytes()[..3]].concat();
    let sig_v2 = [&height_push[..], &[0x00], &quote_tag_v2(2, &payee_hash)].concat();
    assert_eq!(quote_tag_v2(2, &payee_hash).len(), 50);
    let (m, y, p) = ((250_000_000u64, miner.clone()), (31_250_000u64, ydf.clone()), (2_500_000u64, pool.clone()));
    let with = |head: Vec<(u64, Vec<u8>)>, f: &dyn Fn(&mut Vec<(u64, Vec<u8>)>)| { let mut o = [head, run.clone()].concat(); f(&mut o); o };
    let id = |_: &mut Vec<(u64, Vec<u8>)>| {};
    let cases: Vec<(&str, Vec<u8>, Vec<(u64, Vec<u8>)>)> = vec![
        ("v2-tag-ydf-pool-fee-records", sig_v2.clone(), with(vec![m.clone(), y.clone(), p.clone()], &id)),
        ("no-head-records-only", height_push.clone(), with(vec![], &id)),
        ("sapling-miner-ydf-only", sig_v2.clone(), with(vec![y.clone()], &id)),
        ("free-head-extra-outputs", sig_v2.clone(), with(vec![m.clone(), (1_000, p2pkh(63)), y.clone(), p.clone(), (0, vec![0x6a, 0x01, 0x00])], &id)),
        ("pool-fee-before-ydf", sig_v2.clone(), with(vec![m.clone(), p.clone(), y.clone()], &id)),
        ("refused-record-merged-into-the-miner-output", sig_v2.clone(), {
            let mut o = vec![(m.0 + run[0].0, miner.clone()), y.clone(), p.clone()];
            o.extend(run[1..].iter().cloned());
            o
        }),
        ("refused-record-missing", sig_v2.clone(), with(vec![m.clone(), y.clone(), p.clone()], &|o| { o.remove(4); })),
        ("refused-records-out-of-order", sig_v2.clone(), with(vec![m.clone(), y.clone(), p.clone()], &|o| o.swap(3, 4))),
        ("refused-record-one-zatoshi-short", sig_v2.clone(), with(vec![m.clone(), y.clone(), p.clone()], &|o| o[5].0 -= 1)),
        ("refused-record-one-zatoshi-over", sig_v2.clone(), with(vec![m.clone(), y.clone(), p.clone()], &|o| o[5].0 += 1)),
        ("refused-output-after-the-run", sig_v2.clone(), with(vec![m.clone(), y.clone(), p.clone()], &|o| o.push((1_000, p2pkh(63))))),
        ("refused-zero-value-record-output", sig_v2.clone(), with(vec![m.clone(), y.clone(), p.clone()], &|o| o.push((0, pqpkh(64, 1))))),
        ("refused-same-script-paid-twice", sig_v2.clone(), with(vec![m.clone(), y.clone(), p.clone()], &|o| {
            let i = 3 + run.iter().position(|x| x.1 == pqpkh(61, 1)).unwrap();
            let v = o[i].0;
            o[i].0 = v / 2;
            o.insert(i + 1, (v - v / 2, pqpkh(61, 1)));
        })),
        ("refused-too-few-outputs", height_push.clone(), run[..2].to_vec()),
    ];
    for (name, sig, outputs) in cases {
        let r = check_coinbase(&outputs, &bp.run);
        assert_eq!(r.is_ok(), !name.starts_with("refused"), "{name}");
        out.push(json!({"kind": "coinbase", "name": name, "run_of": "two-bundles-scripts-coincide-with-the-head", "script_sig": hx(&sig),
            "outputs": outputs.iter().map(|(v, s)| json!([v.to_string(), hx(s)])).collect::<Vec<_>>(),
            "result": match r { Ok(()) => "ok".to_string(), Err(e) => format!("{e:?}") }}));
    }
    // No record paid: any coinbase is accepted, the run is empty.
    let none: Vec<(Node, Applied)> = vec![(Node::merge(vec![s(1, vec![]), s(1, vec![])]), vec![cl(0), cl(0)])];
    let bp0 = block_pay(&none);
    assert!(bp0.run.is_empty());
    let mut v = block_json(&none, &bp0);
    v["kind"] = json!("coinbase-run");
    v["name"] = json!("unclaimed-tree-no-run");
    out.push(v);
    // Since 0.5.1 (SPEC-207): a record per proof. First-paid order runs over a node's
    // slots A, I1, I2, T, a merge before its children; an unclaimed slot and a slot
    // whose script was paid earlier add no entry.
    let pp: Vec<(Node, Applied)> = vec![(
        mrecs(vec![subr(3, vec![pqpkh(80, 1), p2pkh(81), p2sh(82), pqpkh(83, 2)]), subr(1, vec![p2pkh(81), vec![], pqpkh(84, 1)])], vec![pqpkh(85, 2), pqpkh(83, 2), p2sh(86)]),
        vec![cl(0), cl(1), cl(0), cl(2)],
    )];
    let bpp = block_pay(&pp);
    assert_eq!(bpp.run.iter().map(|x| x.0.clone()).collect::<Vec<_>>(), vec![pqpkh(85, 2), pqpkh(83, 2), p2sh(86), pqpkh(80, 1), p2pkh(81), p2sh(82), pqpkh(84, 1)]);
    let mut v = block_json(&pp, &bpp);
    v["kind"] = json!("coinbase-run");
    v["name"] = json!("a-record-per-proof-slot-order");
    out.push(v);
    // Since 0.5.1 (SPEC-211): a run of more than RECORD_RUN_MAX entries is refused. Entry i
    // is the P2SH script over `LE32(i) || 0^16` with value 1; the coinbase is the run alone.
    for n in [RECORD_RUN_MAX, RECORD_RUN_MAX + 1] {
        let run: Vec<(Vec<u8>, u64)> = (0..n as u32).map(|i| ([&[0xa9u8, 0x14][..], &i.to_le_bytes(), &[0u8; 16], &[0x87]].concat(), 1)).collect();
        let outs: Vec<(u64, Vec<u8>)> = run.iter().map(|(s, v)| (*v, s.clone())).collect();
        let r = check_coinbase(&outs, &run);
        assert_eq!(r.is_ok(), n == RECORD_RUN_MAX);
        out.push(json!({"kind": "run-cap", "name": if r.is_ok() { "run-at-the-cap" } else { "refused-run-one-above-the-cap" }, "entries": n, "record_run_max": RECORD_RUN_MAX,
            "result": match r { Ok(()) => "ok".to_string(), Err(e) => format!("{e:?}") }}));
    }
    file_at("0.6.0", "since 0.6.0 unscaled (v_s = P_s, SPEC-230): the coinbase record run: the last r transparent outputs, first-paid order over a record per proof (0.5.1), aggregated per script, at most RECORD_RUN_MAX entries (0.5.1); a free head (miner, YDF, pool fee, others); a v2 quote tag in the scriptSig is not read", "13.3.12", out)
}

/// §16.2 W5 since 0.5.0 (SPEC-205): each bundle's weight and bytes include
/// `9 + len(s)` for every script it pays first with a positive value.
pub fn v_weight() -> Value {
    let mut out = Vec::new();
    // Sizing: d distinct fresh scripts, all positive, each output 9 + len bytes.
    for (d, kind, len) in [(40usize, "tx_pqpkh", 35usize), (2005, "tx_pqpkh", 35), (5460, "tx_pqpkh", 35), (40, "p2pkh", 25), (2005, "p2pkh", 25), (5460, "p2pkh", 25),
        (40, "p2sh", 23), (2005, "p2sh", 23), (5460, "p2sh", 23)] {
        let owed: Vec<(Vec<u8>, u64, usize)> = (0..d as u32).map(|i| ([&i.to_le_bytes()[..], &vec![0u8; len - 4]].concat(), 1, 0)).collect();
        let w = crate::safety::coinbase_weight(1, &owed, &vec![1; d]);
        out.push(json!({"kind": "sizing", "addresses": d, "script": kind, "output_bytes": 9 + len, "coinbase_bytes": w[0]}));
    }
    assert_eq!(crate::safety::coinbase_weight(1, &(0..RECORD_RUN_MAX).map(|_| (vec![0; 35], 1, 0)).collect::<Vec<_>>(), &vec![1; RECORD_RUN_MAX])[0], 240_240);
    // The record counts behind the sizing rows: 1,500 payments (502 jobs: 502 A proofs and
    // 1,503 B node proofs) and the full 4/4/5 tree (1,365 record nodes of 4 records).
    {
        let level = |n: usize| -> Vec<usize> { (0..n.div_ceil(4)).map(|i| (n - 4 * i).min(4)).collect() };
        let (mut nodes, mut recs, mut width) = (0usize, 0usize, 1500usize);
        loop {
            let l = level(width);
            nodes += l.len();
            recs += l.iter().map(|&k| record_slots(k)).sum::<usize>();
            width = l.len();
            if width == 1 { break; }
        }
        assert_eq!((nodes, recs), (502, 2005));
        let full = (0..5).fold(Node::sub(4, vec![]), |t, _| Node::merge(vec![t; 4]));
        let count = crate::safety::bundle_pay(&full, &vec![None; 4096]).records.len();
        assert_eq!(count, RECORD_RUN_MAX);
        out.push(json!({"kind": "record-count", "payments": 1500, "jobs": nodes, "records": recs, "full_tree_record_nodes": 1365, "full_tree_records": count}));
    }
    // Since 0.5.1 (SPEC-213), computed: what one bundle of full arity costs in W5 with the payee
    // table, counting its transfers at 232 bytes, the tree field and the run (as §16.2's capacity
    // figure does), with the two root proofs at the sizes §16.2 uses; TX_PQPKH scripts.
    {
        const ROOT_A: u64 = 875_309;
        const ROOT_B: u64 = 713_602;
        let room = BLOCK_WEIGHT_MAX - LEAF_RESERVE - ROOT_A - ROOT_B;
        // The tree of `n` transfers built bottom-up in groups of four; `p` distinct scripts (at most its records).
        let size = |n: usize, p: usize| -> (u64, usize, usize) {
            let mut level: Vec<Node> = (0..n.div_ceil(4)).map(|i| Node::sub((n - 4 * i).min(4) as u8, vec![])).collect();
            while level.len() > 1 {
                level = level.chunks(4).map(|c| Node::merge(c.to_vec())).collect();
            }
            let tree = level.pop().unwrap();
            let recs = crate::safety::bundle_pay(&tree, &vec![None; n]).records.len();
            let p = p.min(recs);
            // The tree field: the unclaimed encoding has the node bytes and an empty table; add p entries.
            let field = encode_tree(&tree).len() as u64 + p as u64 * 36;
            (232 * n as u64 + field + p as u64 * 44, recs, p)
        };
        let max_n = |p: usize| (1..=4096usize).rev().find(|&n| size(n, p).0 <= room).unwrap();
        // Since 0.5.2 (SPEC-214) the full tree may not fit: then no payee count does (null).
        let max_p = (0..=RECORD_RUN_MAX).rev().find(|&p| size(4096, p).0 <= room);
        assert_eq!((room, size(4096, 0).0, size(4096, 40).0, max_n(40), max_n(usize::MAX), max_p), (855_089, 963_924, 967_124, 3619, 2499, None));
        out.push(json!({"kind": "capacity", "computed": true, "root_proof_a": ROOT_A, "root_proof_b": ROOT_B, "room": room, "transfer_bytes": 232, "script": "tx_pqpkh",
            "full_tree_unclaimed": size(4096, 0).0, "full_tree_40_payees": size(4096, 40).0, "full_tree_max_payees": max_p,
            "transfers_40_payees": max_n(40), "transfers_all_fresh": max_n(usize::MAX),
            "n1500_40_payees": size(1500, 40).0, "n1500_all_fresh": size(1500, usize::MAX).0}));
    }
    let s = |n: usize, script: Vec<u8>| Node::sub(n as u8, script);
    let a = (Node::merge_with(vec![s(2, pqpkh(70, 2)), s(1, pqpkh(71, 2))], pqpkh(72, 1)), vec![cl(0), cl(0), cl(1)]);
    let b = (Node::merge(vec![s(1, pqpkh(71, 2)), s(1, p2pkh(73))]), vec![cl(3), cl(0)]);
    let c = (Node::merge_with(vec![s(1, pqpkh(70, 2)), s(1, p2sh(74))], pqpkh(72, 1)), vec![cl(2), cl(2)]);
    let cases: Vec<(&str, Vec<(Node, Applied)>)> = vec![
        ("repeated-scripts-first-paid", vec![a.clone(), b.clone(), c.clone()]),
        ("reordered-bundles", vec![c.clone(), b.clone(), a.clone()]),
        ("skipped-record-does-not-pay-first", vec![(a.0.clone(), vec![None, None, cl(1)]), b.clone(), c.clone()]),
    ];
    for (name, bundles) in cases {
        let bp = block_pay(&bundles);
        let mut v = block_json(&bundles, &bp);
        v["kind"] = json!("w5-coinbase");
        v["name"] = json!(name);
        out.push(v);
    }
    // W5 with the term: bundle bytes (weight equal) at the limit less the term, accepted; one more, refused.
    let bp = block_pay(&[a.clone(), b.clone(), c.clone()]);
    let term: u64 = bp.cb_weight.iter().sum();
    for (name, extra) in [("w5-at-the-limit", 0u64), ("w5-one-over", 1)] {
        let wsum = BLOCK_WEIGHT_MAX - LEAF_RESERVE - term + extra;
        let ok = wsum + term <= BLOCK_WEIGHT_MAX - LEAF_RESERVE;
        out.push(json!({"kind": "w5", "name": name, "bundle_weight": wsum.to_string(), "coinbase_terms": bp.cb_weight, "limit": (BLOCK_WEIGHT_MAX - LEAF_RESERVE).to_string(),
            "result": if ok { "ok" } else { "BundleWeight" }}));
    }
    file_at("0.6.0", "since 0.6.0 with unscaled run values: W5's coinbase term: 9 + len(s) per script a bundle pays first with a positive value; sizing at 40, 2,005 and 5,460 addresses (0.5.1: a record per proof); capacity with the payee table (0.5.1, computed)", "16.2", out)
}
