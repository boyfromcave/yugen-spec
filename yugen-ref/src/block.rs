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
