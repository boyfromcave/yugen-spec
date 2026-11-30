//! Block-level pool rules (§13.3.2, §13.3.6, §15.6): the leaf transfers and
//! bundles of a block in order, the block's running debit `D` (rule DR), and
//! the undo record of every block. Since 0.6.0 (free movement) a block has no
//! queue service, no released exit claims and no frozen-mode entry;
//! `vectors/bundle_rules.json` kind `block-sequence` fixes what is left.

use crate::bundle::{connect_bundle_at, connect_leaf_at, BView, Env, Invalid, Outpoint, Pool, TView, Utxo};
use crate::params::BUNDLE_ONCE_WINDOW;
use crate::B32;
use std::collections::{BTreeMap, BTreeSet};

/// The pool. (To 0.5.5 the chain also kept the outflow window, the creation
/// height of the pool's outputs and the frozen-mode claims.)
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Chain {
    pub pool: Pool,
}

/// The block's height and the pool cap in force at it (§13.3.6).
#[derive(Clone, Copy, Debug)]
pub struct BlockEnv {
    pub h: u32,
    pub cap: u64,
}

impl BlockEnv {
    pub fn env(&self) -> Env {
        Env { h: self.h, cap: self.cap }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Item {
    Leaf { txid: B32, transfer: TView },
    Bundle(BView),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockError {
    /// Item `i` is invalid.
    Item(usize, Invalid),
}

/// The undo record of one block (§13.3.2): the pool balance before the block,
/// the nullifiers added, the commitments appended, and the previous value of
/// every transparent output the block created or spent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockUndo {
    pub balance: u64,
    pub nullifiers: Vec<B32>,
    pub commitments: u64,
    pub outputs: Vec<(Outpoint, Option<Utxo>)>,
}

/// What the block did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Connected {
    /// The block's running debit `D` after its last transfer (§13.3.2, rule DR):
    /// the pool balance fell by exactly this.
    pub debit: i64,
    /// The block's applied Yugen fees `F`, all of them claimable by the
    /// coinbase (§13.3.3, SPEC-230).
    pub fees: u64,
    /// The fees of skipped bundled transfers: not block fees (§13.3.2).
    pub skipped_fees: u64,
}

/// Connects one block. Nothing changes when an item is invalid.
pub fn connect_block(chain: &mut Chain, be: &BlockEnv, items: &[Item]) -> Result<(BlockUndo, Connected), BlockError> {
    let before = chain.clone();
    let mut c = chain.clone();
    let env = be.env();
    let (mut debit, mut fees, mut skipped_fees) = (0i64, 0u64, 0u64);
    for (i, item) in items.iter().enumerate() {
        let r = match item {
            Item::Leaf { txid, transfer } => connect_leaf_at(&mut c.pool, &env, *txid, transfer, &mut debit),
            Item::Bundle(b) => connect_bundle_at(&mut c.pool, &env, b, &mut debit),
        }
        .map_err(|e| BlockError::Item(i, e))?;
        fees += r.fees;
        skipped_fees += r.skipped_fees;
    }
    assert_eq!(before.pool.balance as i128 - debit as i128, c.pool.balance as i128);
    // The undo record: everything that differs from the state before the block.
    let mut outputs = Vec::new();
    let keys: BTreeSet<Outpoint> = before.pool.utxos.keys().chain(c.pool.utxos.keys()).copied().collect();
    for o in keys {
        let (u0, u1) = (before.pool.utxos.get(&o).copied(), c.pool.utxos.get(&o).copied());
        if u0 != u1 {
            outputs.push((o, u0));
        }
    }
    let undo = BlockUndo {
        balance: before.pool.balance,
        nullifiers: c.pool.nullifiers.difference(&before.pool.nullifiers).copied().collect(),
        commitments: c.pool.commitments - before.pool.commitments,
        outputs,
    };
    *chain = c;
    Ok((undo, Connected { debit, fees, skipped_fees }))
}

/// Reverses exactly what the undo record lists.
pub fn disconnect_block(chain: &mut Chain, undo: &BlockUndo) {
    for x in &undo.nullifiers {
        assert!(chain.pool.nullifiers.remove(x));
    }
    chain.pool.commitments -= undo.commitments;
    for (o, u) in &undo.outputs {
        match u {
            Some(u) => chain.pool.utxos.insert(*o, *u),
            None => chain.pool.utxos.remove(o),
        };
    }
    chain.pool.balance = undo.balance;
}

/// Rule B1b (§15.6, since 0.6.0, SPEC-234): a bundle transaction is mined at most
/// once in a chain. `block` is the block's transactions in order, the coinbase
/// included, each `(txid, is_bundle)`; `chain` maps the heights of earlier blocks
/// of the same chain to the txids they hold (heights outside the window are not
/// read). The block at height `h` is invalid if a bundle's txid is that of an
/// earlier transaction of the block (a), or of a transaction in a block at a
/// height in `[h - BUNDLE_ONCE_WINDOW, h - 1]` (b). Returns the position in
/// `block` of the first offending bundle. Only txids are read: never whether an
/// output is spent.
pub fn bundle_once(h: u32, block: &[(B32, bool)], chain: &BTreeMap<u32, Vec<B32>>) -> Result<(), usize> {
    let recent: BTreeSet<&B32> = chain.range(h.saturating_sub(BUNDLE_ONCE_WINDOW)..h).flat_map(|(_, ts)| ts.iter()).collect();
    for (i, (t, bundle)) in block.iter().enumerate() {
        if *bundle && (block[..i].iter().any(|(u, _)| u == t) || recent.contains(t)) {
            return Err(i);
        }
    }
    Ok(())
}

/// The block's Merkle root as the base chain computes it (Bitcoin lineage: SHA-256d of
/// the two children's 64 bytes; a level with an odd number of nodes pairs its last node
/// with itself), over the txids as their bytes are written (internal order, not the
/// reversed display order), and the **Merkle-mutation flag** of ycashd's context-free
/// block check (CVE-2012-2459; ycashd `consensus/merkle.cpp` `ComputeMerkleRoot`, Bitcoin
/// Core's test since 0.13): set when, at any level, the two nodes of any pair
/// `(i, i + 1)`, `i` even, are equal (tested before an odd level's last node is paired with
/// itself). This covers every list with the same root as a shorter one (for example
/// `[cb, X, T, T]` and `[cb, X, T]`) and more (`[cb, X, T, T, Y, Z]`); ycashd refuses each as
/// `bad-txns-duplicate` without marking the block hash failed, before any Yugen rule
/// (§15.6, rule B1b). An empty list has the root zero and one txid is its own root.
pub fn merkle_root_mutated(txids: &[B32]) -> (B32, bool) {
    if txids.is_empty() {
        return ([0u8; 32], false);
    }
    let mut level: Vec<B32> = txids.to_vec();
    let mut mutated = false;
    while level.len() > 1 {
        let n = level.len();
        mutated |= (0..n - 1).step_by(2).any(|i| level[i] == level[i + 1]);
        level = (0..n).step_by(2).map(|i| sha256d64(&level[i], &level[(i + 1).min(n - 1)])).collect();
    }
    (level[0], mutated)
}

/// The every-pair test on its own (Bitcoin Core's `ComputeMerkleRoot` since 0.13). It is
/// the test ycashd applies, so it equals `merkle_root_mutated`'s flag; kept for the
/// vectors' `mutated_every_pair` field. (Corrected in 0.6.0 before tagging: an earlier
/// text said ycashd flagged only the last two nodes of an even level.)
pub fn merkle_mutated_every_pair(txids: &[B32]) -> bool {
    let mut level: Vec<B32> = txids.to_vec();
    let mut mutated = false;
    while level.len() > 1 {
        let n = level.len();
        mutated |= (0..n.saturating_sub(1)).step_by(2).any(|i| level[i] == level[i + 1]);
        level = (0..n).step_by(2).map(|i| sha256d64(&level[i], &level[(i + 1).min(n - 1)])).collect();
    }
    mutated
}

/// What a node concludes from a block's transaction list alone (§15.6, "Mined once"):
/// the Merkle-mutation guard first, then rule B1b.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShapeClass {
    /// Neither the guard nor B1b refuses the list (other rules may).
    ValidShape,
    /// B1b refuses it: a verdict on the block hash (no other list has its root).
    HashLevel,
    /// The guard refuses it: this body is invalid, the hash is not marked failed (another
    /// body with the same root may be valid).
    BodyReplaceable,
}

impl ShapeClass {
    pub fn label(self) -> &'static str {
        match self {
            ShapeClass::ValidShape => "valid-shape",
            ShapeClass::HashLevel => "invalid, hash-level",
            ShapeClass::BodyReplaceable => "invalid, body-replaceable",
        }
    }
}

/// The guard before B1b: a mutated list is body-replaceable whatever B1b would say;
/// otherwise B1b's verdict holds for the block hash. Returns the class and ycashd's
/// reject reason.
pub fn block_shape(h: u32, block: &[(B32, bool)], chain: &BTreeMap<u32, Vec<B32>>) -> (ShapeClass, Option<&'static str>) {
    let txids: Vec<B32> = block.iter().map(|(t, _)| *t).collect();
    if merkle_root_mutated(&txids).1 {
        return (ShapeClass::BodyReplaceable, Some("bad-txns-duplicate"));
    }
    match bundle_once(h, block, chain) {
        Ok(()) => (ShapeClass::ValidShape, None),
        Err(_) => (ShapeClass::HashLevel, Some("bad-yugen-bundle-duplicate")),
    }
}

/// SHA-256d of `a || b` (FIPS 180-4), the base chain's Merkle node hash.
fn sha256d64(a: &B32, b: &B32) -> B32 {
    let mut m = [0u8; 64];
    m[..32].copy_from_slice(a);
    m[32..].copy_from_slice(b);
    sha256(&sha256(&m))
}

/// SHA-256 (FIPS 180-4); used only for the base chain's Merkle tree.
pub fn sha256(data: &[u8]) -> B32 {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01,
        0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
        0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
        0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08,
        0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut hs: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[4 * i..4 * i + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let mut v = hs;
        for i in 0..64 {
            let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
            let ch = (v[4] & v[5]) ^ (!v[4] & v[6]);
            let t1 = v[7].wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
            let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            let t2 = s0.wrapping_add(maj);
            v = [t1.wrapping_add(t2), v[0], v[1], v[2], v[3].wrapping_add(t1), v[4], v[5], v[6]];
        }
        for i in 0..8 {
            hs[i] = hs[i].wrapping_add(v[i]);
        }
    }
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[4 * i..4 * i + 4].copy_from_slice(&hs[i].to_be_bytes());
    }
    out
}
