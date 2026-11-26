//! Block-level pool rules since 0.3.1 (§13.3.2, §13.3.5, §13.3.8, §15.6): queue
//! service at the start of a block, leaf transfers, bundles, released exit
//! claims in normal mode, voiding at frozen-mode entry, and the undo record of
//! every block. Findings B-1 to B-4 and O-1 of the 0.3 models are each one rule
//! here; `vectors/bundle_rules.json` kind `block-sequence` fixes them.

use crate::bundle::{connect_bundle, connect_leaf, BView, Env, Invalid, Outpoint, Pool, TView, Utxo};
use crate::safety::{classify_withdrawal, Outflow};
use crate::params::SMALL_WITHDRAWAL_MAX;
use crate::B32;
use std::collections::{BTreeMap, BTreeSet};

/// The pool together with what only block-level rules need: the outflow window
/// that `G` and `I` belong to, the creation height of every output the pool
/// rules created (a voided output's bucket, §13.3.9), and the frozen-mode
/// claims made by voiding.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Chain {
    pub pool: Pool,
    pub window: u32,
    pub created: BTreeMap<Outpoint, u32>,
    /// `(amount, creation height)` of every voided output and queue entry.
    pub claims: Vec<(u64, u32)>,
}

/// The block's height, its outflow window, and the chain values the rules read
/// (`cap(h)`, `K` and `Ks` of the window, the exit maturity in force).
#[derive(Clone, Copy, Debug)]
pub struct BlockEnv {
    pub h: u32,
    pub window: u32,
    pub cap: u64,
    pub k: u64,
    pub ks: u64,
    pub maturity: u32,
}

impl BlockEnv {
    pub fn env(&self) -> Env {
        Env { h: self.h, cap: self.cap, k: self.k, ks: self.ks, maturity: self.maturity }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Item {
    Leaf { txid: B32, transfer: TView },
    Bundle(BView),
    /// X8 in normal mode (O-1): a released exit claim of `amount` is a withdrawal
    /// whose one output is `(txid, 0)`. Releases come at the end of the block.
    Release { txid: B32, amount: u64 },
    /// A canary or a release puts the pool in frozen mode at this point.
    Freeze,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockError {
    /// Item `i` is invalid.
    Item(usize, Invalid),
}

/// The undo record of one block (§13.3.2 since 0.3.1, B-3): the scalars as they
/// were before the block, `G`, `I` and the window among them, whatever the block
/// holds; the nullifiers added; the commitments appended; and the previous value
/// of every transparent output the block created, spent, served or voided.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockUndo {
    pub balance: u64,
    pub gross: u64,
    pub immediate: u64,
    pub window: u32,
    pub queue: Vec<(B32, Vec<u32>, u64)>,
    pub frozen: bool,
    pub claims: usize,
    pub nullifiers: Vec<B32>,
    pub commitments: u64,
    pub outputs: Vec<(Outpoint, Option<Utxo>, Option<u32>)>,
}

/// What each item did: the outflow class of a leaf withdrawal or a release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Connected {
    /// Queue entries served at the start of the block: `(txid, amount)`.
    pub served: Vec<(B32, u64)>,
    pub classes: Vec<Option<Outflow>>,
    /// Amount voided at frozen-mode entry, credited to `B` (B-2).
    pub voided: u64,
}

/// Connects one block. Nothing changes when an item is invalid.
pub fn connect_block(chain: &mut Chain, be: &BlockEnv, items: &[Item]) -> Result<(BlockUndo, Connected), BlockError> {
    let before = chain.clone();
    let mut c = chain.clone();
    // A new window starts with G = I = 0.
    if be.window != c.window {
        c.pool.gross = 0;
        c.pool.immediate = 0;
        c.window = be.window;
    }
    let env = be.env();
    // Queue service at the start of the block (B-1): the entry was debited from
    // B when it was applied; serving it counts it to G and starts its maturity.
    let mut served = Vec::new();
    if !c.pool.frozen && !c.pool.paused {
        while let Some((txid, outs, a)) = c.pool.queue.first().cloned() {
            if c.pool.gross as u128 + a as u128 > be.k as u128 {
                break;
            }
            c.pool.queue.remove(0);
            c.pool.gross += a;
            for i in outs {
                let o = Outpoint { txid, index: i };
                if let Some(u) = c.pool.utxos.get_mut(&o) {
                    u.spendable_from = be.h + be.maturity;
                }
            }
            served.push((txid, a));
        }
    }
    let mut classes = Vec::new();
    let mut voided = 0u64;
    for (i, item) in items.iter().enumerate() {
        let err = |e| BlockError::Item(i, e);
        match item {
            Item::Leaf { txid, transfer } => {
                let r = connect_leaf(&mut c.pool, &env, *txid, transfer).map_err(err)?;
                for o in &r.undo.created {
                    c.created.insert(*o, be.h);
                }
                classes.push(match r.verdicts[0] {
                    crate::bundle::Verdict::Applied(x) => x,
                    _ => unreachable!(),
                });
            }
            Item::Bundle(b) => {
                let r = connect_bundle(&mut c.pool, &env, b).map_err(err)?;
                for o in &r.undo.created {
                    c.created.insert(*o, be.h);
                }
                classes.push(None);
            }
            Item::Release { txid, amount } => {
                if c.pool.frozen {
                    return Err(err(Invalid::Frozen));
                }
                // B-4: a reveal above K is refused (X1), so a release never is.
                if *amount > be.k {
                    return Err(err(Invalid::AboveWindowCap(0)));
                }
                if c.pool.balance < *amount {
                    return Err(err(Invalid::PoolNegative(0)));
                }
                c.pool.balance -= amount;
                let class = classify_withdrawal(*amount, c.pool.gross, c.pool.immediate, be.k, be.ks, SMALL_WITHDRAWAL_MAX);
                let from = match class {
                    Outflow::Immediate => {
                        c.pool.gross += amount;
                        c.pool.immediate += amount;
                        be.h
                    }
                    Outflow::Maturing => {
                        c.pool.gross += amount;
                        be.h + be.maturity
                    }
                    Outflow::Queued => {
                        c.pool.queue.push((*txid, vec![0], *amount));
                        u32::MAX
                    }
                };
                let o = Outpoint { txid: *txid, index: 0 };
                c.pool.utxos.insert(o, Utxo { value: *amount, spendable_from: from });
                c.created.insert(o, be.h);
                classes.push(Some(class));
            }
            Item::Freeze => {
                if c.pool.frozen {
                    return Err(err(Invalid::Frozen));
                }
                // B-2: every output the pool rules created that has not matured,
                // queued ones included, is voided; its amount is credited back to
                // B and becomes a claim in its creation bucket.
                let unmatured: Vec<Outpoint> = c
                    .pool
                    .utxos
                    .iter()
                    .filter(|(o, u)| c.created.contains_key(o) && u.spendable_from > be.h)
                    .map(|(o, _)| *o)
                    .collect();
                for o in unmatured {
                    let u = c.pool.utxos.remove(&o).unwrap();
                    c.pool.balance += u.value;
                    voided += u.value;
                    c.claims.push((u.value, c.created[&o]));
                }
                c.pool.queue.clear();
                c.pool.frozen = true;
                classes.push(None);
            }
        }
    }
    // The undo record: everything that differs from the state before the block.
    let mut outputs = Vec::new();
    let keys: BTreeSet<Outpoint> = before.pool.utxos.keys().chain(c.pool.utxos.keys()).chain(before.created.keys()).chain(c.created.keys()).copied().collect();
    for o in keys {
        let (u0, u1) = (before.pool.utxos.get(&o).copied(), c.pool.utxos.get(&o).copied());
        let (c0, c1) = (before.created.get(&o).copied(), c.created.get(&o).copied());
        if u0 != u1 || c0 != c1 {
            outputs.push((o, u0, c0));
        }
    }
    let undo = BlockUndo {
        balance: before.pool.balance,
        gross: before.pool.gross,
        immediate: before.pool.immediate,
        window: before.window,
        queue: before.pool.queue.clone(),
        frozen: before.pool.frozen,
        claims: before.claims.len(),
        nullifiers: c.pool.nullifiers.difference(&before.pool.nullifiers).copied().collect(),
        commitments: c.pool.commitments - before.pool.commitments,
        outputs,
    };
    *chain = c;
    Ok((undo, Connected { served, classes, voided }))
}

/// Reverses exactly what the undo record lists.
pub fn disconnect_block(chain: &mut Chain, undo: &BlockUndo) {
    for x in &undo.nullifiers {
        assert!(chain.pool.nullifiers.remove(x));
    }
    chain.pool.commitments -= undo.commitments;
    for (o, u, c) in &undo.outputs {
        match u {
            Some(u) => chain.pool.utxos.insert(*o, *u),
            None => chain.pool.utxos.remove(o),
        };
        match c {
            Some(c) => chain.created.insert(*o, *c),
            None => chain.created.remove(o),
        };
    }
    chain.pool.balance = undo.balance;
    chain.pool.gross = undo.gross;
    chain.pool.immediate = undo.immediate;
    chain.window = undo.window;
    chain.pool.queue = undo.queue.clone();
    chain.pool.frozen = undo.frozen;
    chain.claims.truncate(undo.claims);
}
