//! Integer arithmetic of the consensus safety rules (spec §13.3): the pool cap
//! schedule, the turnstile with the block's running debit, the provers' pay,
//! the coinbase record run and the block weight. No floating point anywhere.
//!
//! Since 0.6.0 (free movement, SPEC-226 to SPEC-233) the value-cap ratchet, the
//! outflow window and its classification, maturity, the fee budgets, the pause,
//! the bounties, the canary reserve and the frozen-mode settlement are
//! withdrawn; their functions are gone from this file with them.

use crate::bundle::Node;
use crate::params::*;

/// §13.3.6 since 0.6.0 (SPEC-227): why a pool cap schedule is not well formed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScheduleError {
    /// It has no entry.
    Empty,
    /// The first entry's height is not 0.
    FirstHeight,
    /// Entry `i`'s height is not above entry `i - 1`'s.
    Height(usize),
    /// Entry `i`'s cap is below entry `i - 1`'s.
    CapFalls(usize),
    /// Entry `i`'s cap is above `MAX_MONEY`.
    CapRange(usize),
}

/// §13.3.6 since 0.6.0 (SPEC-227): a network's pool cap schedule, entries
/// `(height, cap in zatoshi)`. Built only through `new`, so a value of this
/// type is always well formed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapSchedule(Vec<(u32, u64)>);

impl CapSchedule {
    /// Well formed if and only if: at least one entry; the first height 0;
    /// heights strictly rising; caps never falling; every cap at most
    /// `MAX_MONEY`. The checks run in that order per entry, the range first.
    pub fn new(entries: &[(u32, u64)]) -> Result<CapSchedule, ScheduleError> {
        if entries.is_empty() {
            return Err(ScheduleError::Empty);
        }
        if entries[0].0 != 0 {
            return Err(ScheduleError::FirstHeight);
        }
        for (i, e) in entries.iter().enumerate() {
            if e.1 > MAX_MONEY {
                return Err(ScheduleError::CapRange(i));
            }
            if i > 0 && e.0 <= entries[i - 1].0 {
                return Err(ScheduleError::Height(i));
            }
            if i > 0 && e.1 < entries[i - 1].1 {
                return Err(ScheduleError::CapFalls(i));
            }
        }
        Ok(CapSchedule(entries.to_vec()))
    }

    /// Every network's schedule at Yugen's activation: one entry, 1,000,000 YEC.
    pub fn at_activation() -> CapSchedule {
        CapSchedule(vec![(0, POOL_CAP_AT_ACTIVATION)])
    }

    pub fn entries(&self) -> &[(u32, u64)] {
        &self.0
    }

    /// `cap(h)`: the cap of the last entry whose height is at or below `h`.
    pub fn cap(&self, h: u32) -> u64 {
        self.0.iter().rev().find(|e| e.0 <= h).expect("the first height is 0").1
    }
}

/// What the pool rules decide for one transfer at its place in a block
/// (§13.3.2, §13.3.6, §15.6 S3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolStep {
    /// Applied: the pool balance and the block's running debit after it.
    Applied { balance: u64, debit: i64 },
    /// S3: a bundled deposit that would take `B` above `cap(h)`; nothing moves
    /// and its fee is not a block fee.
    SkipCap,
    /// A leaf deposit took `B` above `cap(h)`: `bad-yugen-value-cap`.
    ValueCap,
    /// `B` would leave `[0, MAX_MONEY]`, or the running debit `D` would leave
    /// `[-MAX_MONEY, MAX_MONEY]` (rule DR): `bad-yugen-turnstile`.
    Turnstile,
}

/// A transfer's debit `d = value_balance + fee` (§13.3.2), with
/// `value_balance = vb_out - vb_in`. Inputs within `MAX_MONEY` and a fee below
/// `2^20` keep it far inside `i64`; the type is `i128` so that no caller's
/// input can wrap it.
pub fn transfer_debit(vb_in: u64, vb_out: u64, fee: u64) -> i128 {
    vb_out as i128 - vb_in as i128 + fee as i128
}

/// §13.3.2 (turnstile, rule DR), §13.3.6 (the cap) and §15.6 S3 for one
/// transfer: `balance` is `B` at this point of the block (`B_0 - D`), `debit`
/// the block's running debit `D`, `d` the transfer's debit, `deposit` whether
/// `value_balance < 0`, `leaf` whether it is a leaf transfer.
///
/// Order: S3 first for a bundled deposit (a skip, before the turnstile); then
/// the turnstile and rule DR; then, for a leaf deposit, the cap. So at
/// `cap = MAX_MONEY` a leaf deposit past it fails the turnstile, never the cap.
pub fn pool_step(balance: u64, debit: i64, d: i128, deposit: bool, cap: u64, leaf: bool) -> PoolStep {
    let max = MAX_MONEY as i128;
    let after = balance as i128 - d;
    if deposit && !leaf && after > cap as i128 {
        return PoolStep::SkipCap;
    }
    let run = debit as i128 + d;
    if after < 0 || after > max || run < -max || run > max {
        return PoolStep::Turnstile;
    }
    if deposit && leaf && after > cap as i128 {
        return PoolStep::ValueCap;
    }
    PoolStep::Applied { balance: after as u64, debit: run as i64 }
}

/// One transfer as the pool rules of a block see it (`pool_block`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolTransfer {
    pub leaf: bool,
    pub vb_in: u64,
    pub vb_out: u64,
    pub fee: u64,
}

/// What `pool_block` decided: per transfer its debit and step, up to and
/// including the first one that makes the block invalid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolBlock {
    pub steps: Vec<(i128, PoolStep)>,
    /// `None` when the block is valid; else `ValueCap` or `Turnstile`.
    pub invalid: Option<PoolStep>,
    /// `B` after the block (`B_0` when the block is invalid) and the block's
    /// running debit `D` after its last applied transfer.
    pub balance: u64,
    pub debit: i64,
    /// The applied transfers' fees, all of them claimable by the coinbase
    /// (§13.3.3 since 0.6.0), and the skipped transfers' fees, which are not
    /// block fees (§13.3.2).
    pub fees: u64,
    pub skipped_fees: u64,
}

/// §13.3.2 and §13.3.6 for the Yugen transfers of one block, in block order,
/// against the cap in force at the block's height: the pool arithmetic alone
/// (no nullifiers, no coins). `balance` is `B_0`.
pub fn pool_block(cap: u64, balance: u64, transfers: &[PoolTransfer]) -> PoolBlock {
    let mut r = PoolBlock { steps: vec![], invalid: None, balance, debit: 0, fees: 0, skipped_fees: 0 };
    for t in transfers {
        let d = transfer_debit(t.vb_in, t.vb_out, t.fee);
        let step = pool_step(r.balance, r.debit, d, t.vb_in > t.vb_out, cap, t.leaf);
        r.steps.push((d, step));
        match step {
            PoolStep::Applied { balance: b, debit } => {
                r.balance = b;
                r.debit = debit;
                r.fees += t.fee;
            }
            PoolStep::SkipCap => r.skipped_fees += t.fee,
            PoolStep::ValueCap | PoolStep::Turnstile => {
                return PoolBlock { invalid: Some(step), balance, debit: 0, fees: 0, skipped_fees: 0, steps: r.steps };
            }
        }
    }
    r
}

/// One record of a bundle (§13.3.3 since 0.5.1, SPEC-207, SPEC-209): one per
/// proof of every record node (every sub-bundle and every merge of at least two
/// children), nodes in preorder, slots in order. `script` empty = unclaimed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordPay {
    pub script: Vec<u8>,
    /// The slot: 0 `A`, 1 `I1`, 2 `I2`, 3 `T`.
    pub slot: u8,
    /// `L_n`, `F_n` (class fees only) of the record's node, `w_q`, `u_q`.
    pub l: u64,
    pub f: u64,
    pub w: u64,
    pub u: u128,
    /// `floor(POT_b * u_q / U_b)`, 0 when `U_b = 0`; owed only when claimed.
    pub pay: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundlePay {
    /// `F_b`: the applied transfers' full fees (`LEAFFEE` included).
    pub fees: u64,
    /// `POT_b = floor(PROVER_PERMILLE * F_b / 1000)`.
    pub pot: u64,
    /// `U_b`: the sum of every record's `u_q`, claimed or not.
    pub u_total: u128,
    pub records: Vec<RecordPay>,
}

impl BundlePay {
    /// What the bundle owes claimed records; the rest of `POT_b` (unclaimed pay and
    /// the truncation residue) stays with the includer.
    pub fn owed(&self) -> u64 {
        self.records.iter().filter(|r| !r.script.is_empty()).map(|r| r.pay).sum()
    }
}

/// §13.3.3 since 0.5.1 (SPEC-209): the provers' pay in a bundle, per proof.
/// `applied[i]` is `(fee, class_fee)` of transfer `i` when applied, `None` when
/// skipped; the class fee is `BASE_FEE * 2^fee_class` (§7.1), without
/// `LEAF_PROOF_FEE`.
pub fn bundle_pay(tree: &Node, applied: &[Option<(u64, u64)>]) -> BundlePay {
    fn walk(n: &Node, applied: &[Option<(u64, u64)>], out: &mut Vec<RecordPay>) -> (u64, u64) {
        let (l, f, rest) = match n {
            Node::Sub { count, .. } => {
                let xs = &applied[..*count as usize];
                (xs.iter().flatten().count() as u64, xs.iter().flatten().map(|x| x.1).sum::<u64>(), vec![])
            }
            Node::Merge { kids, .. } => (0, 0, kids.clone()),
        };
        let at = out.len();
        for (slot, script) in n.records() {
            out.push(RecordPay { script: script.to_vec(), slot, l: 0, f: 0, w: n.work(slot), u: 0, pay: 0 });
        }
        let end = out.len();
        let (mut l, mut f, mut used) = (l, f, if rest.is_empty() { n.transfers() } else { 0 });
        for k in &rest {
            let (kl, kf) = walk(k, &applied[used..], out);
            l += kl;
            f += kf;
            used += k.transfers();
        }
        for r in &mut out[at..end] {
            r.l = l;
            r.f = f;
            // w * F_n * 2^16 < 2^6 * 2^32 * 2^16 = 2^54; u_q < 2^42.
            r.u = if l == 0 { 0 } else { (r.w as u128 * f as u128) << PAY_FRAC_BITS } / l.max(1) as u128;
        }
        (l, f)
    }
    let mut records = Vec::new();
    walk(tree, applied, &mut records);
    let fees: u64 = applied.iter().flatten().map(|x| x.0).sum();
    let pot = (fees as u128 * PROVER_PERMILLE as u128 / 1000) as u64;
    let u_total: u128 = records.iter().map(|r| r.u).sum();
    for r in &mut records {
        // POT_b * u_q < 2^32 * 2^42: a 128-bit intermediate.
        r.pay = if u_total == 0 { 0 } else { (pot as u128 * r.u / u_total) as u64 };
    }
    assert!(records.iter().map(|r| r.pay as u128).sum::<u128>() <= pot as u128);
    BundlePay { fees, pot, u_total, records }
}

/// §13.3.3 since 0.5.0 (SPEC-204): `P_s` per claimed script over the block's
/// bundles, in first-paid order: the order in which a claimed record with
/// `pay > 0` first names the script, bundles in block order, records in preorder.
/// Also returns, per script, the index of the bundle that pays it first (W5).
pub fn block_owed(bundles: &[BundlePay]) -> Vec<(Vec<u8>, u64, usize)> {
    let mut out: Vec<(Vec<u8>, u64, usize)> = Vec::new();
    for (bi, b) in bundles.iter().enumerate() {
        for r in b.records.iter().filter(|r| !r.script.is_empty() && r.pay > 0) {
            match out.iter_mut().find(|x| x.0 == r.script) {
                Some(x) => x.1 += r.pay,
                None => out.push((r.script.clone(), r.pay, bi)),
            }
        }
    }
    out
}

/// §13.3.12 since 0.5.0 (SPEC-204): the record run, `(script, value)` with
/// only the positive values, in first-paid order. Since 0.6.0 (SPEC-230) the
/// value of a script is `P_s`, unscaled (`run_of`); the `values` argument is
/// kept for W5's weight of a run with given values.
pub fn record_run(owed: &[(Vec<u8>, u64, usize)], values: &[u64]) -> Vec<(Vec<u8>, u64)> {
    owed.iter().zip(values).filter(|(_, &v)| v > 0).map(|(o, &v)| (o.0.clone(), v)).collect()
}

/// §13.3.3 since 0.6.0 (SPEC-230): the block's record run, every claimed
/// script with `v_s = P_s`. `block_owed` lists only scripts with `P_s > 0`.
pub fn run_of(owed: &[(Vec<u8>, u64, usize)]) -> Vec<(Vec<u8>, u64)> {
    record_run(owed, &owed.iter().map(|o| o.1).collect::<Vec<_>>())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoinbaseError {
    /// Since 0.5.1 (SPEC-211): the run has more than `RECORD_RUN_MAX` entries.
    RecordsTooMany,
    /// Fewer transparent outputs than the run needs.
    RecordsMissing,
    /// Output `i` of the run is not the computed one (script or value).
    RecordOutput(usize),
}

/// §13.3.12 since 0.5.0: the last `r` transparent outputs of the coinbase,
/// `(value, script)`, are exactly the run, in order. Outputs before them are
/// free (miner, YDF, pool fee, anything else).
pub fn check_coinbase(outputs: &[(u64, Vec<u8>)], run: &[(Vec<u8>, u64)]) -> Result<(), CoinbaseError> {
    if run.len() > RECORD_RUN_MAX {
        return Err(CoinbaseError::RecordsTooMany);
    }
    if outputs.len() < run.len() {
        return Err(CoinbaseError::RecordsMissing);
    }
    let tail = &outputs[outputs.len() - run.len()..];
    for (i, (o, r)) in tail.iter().zip(run).enumerate() {
        if o.1 != r.0 || o.0 != r.1 {
            return Err(CoinbaseError::RecordOutput(i));
        }
    }
    Ok(())
}

/// §16.2 W5 since 0.5.0 (SPEC-205): the coinbase bytes each bundle adds,
/// `9 + len(s)` for every script it pays first whose value is positive.
pub fn coinbase_weight(n_bundles: usize, owed: &[(Vec<u8>, u64, usize)], values: &[u64]) -> Vec<u64> {
    let mut w = vec![0u64; n_bundles];
    for (o, &v) in owed.iter().zip(values) {
        if v > 0 {
            w[o.2] += 9 + o.0.len() as u64;
        }
    }
    w
}

/// §16.2 (SPEC-82, SPEC-104): the weight rules of a block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxKind {
    Other,
    /// A leaf transfer, canary-root claims included: proofs in system order, A then B.
    Leaf,
    /// Since 0.3.4: a single-system canary claim (§13.2.1), counted under W4 like a
    /// leaf transfer; it carries its system's proof only.
    ClaimA,
    ClaimB,
    Bundle,
    /// A recursion canary claim (§13.2.2): counted with the bundles (W-2).
    RecursionClaim,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxWeight {
    pub kind: TxKind,
    /// Transaction bytes in the block.
    pub bytes: u64,
    /// Length of each proof the transaction commits to.
    pub proofs: Vec<u64>,
}

impl TxWeight {
    pub fn weight(&self) -> u64 {
        self.bytes + self.proofs.iter().sum::<u64>()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WeightError {
    /// W1: a proof longer than `PROOF_BYTES_MAX`.
    ProofSize,
    /// W2: block bytes above `BLOCK_BYTES_MAX`.
    BlockBytes,
    /// W3: block weight above `BLOCK_WEIGHT_MAX`.
    Weight,
    /// W4: a leaf transfer heavier than `LEAF_RESERVE`.
    LeafWeight,
    /// W4 since 0.3.1: a leaf transfer longer than `LEAF_BYTES_RESERVE` bytes.
    LeafBytes,
    /// W4 since 0.3.4 (SPEC-132): a leaf transfer's proof of system A (B) longer
    /// than `LEAF_PROOF_MAX_A` (`LEAF_PROOF_MAX_B`).
    LeafProofA,
    LeafProofB,
    /// W5: bundles and recursion claims heavier than `BLOCK_WEIGHT_MAX - LEAF_RESERVE`.
    BundleWeight,
    /// W5 since 0.3.1 (W-1): their bytes above `BLOCK_BYTES_MAX - LEAF_BYTES_RESERVE`.
    BundleBytes,
}

/// The constants W4 and W5 read (SPEC-132): the current ones are derived from
/// the leaf rows; `v0_3_3` is the 0.3.3 rule, kept for the vectors that show it
/// refusing leaf transfers of the real size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeafLimits {
    pub reserve: u64,
    pub bytes: u64,
    /// `(LEAF_PROOF_MAX_A, LEAF_PROOF_MAX_B)`; `None` under 0.3.3, which had none.
    pub proof_max: Option<(u64, u64)>,
}

impl LeafLimits {
    pub fn current() -> LeafLimits {
        LeafLimits { reserve: LEAF_RESERVE, bytes: LEAF_BYTES_RESERVE, proof_max: Some((LEAF_PROOF_MAX_A, LEAF_PROOF_MAX_B)) }
    }
    pub fn v0_3_3() -> LeafLimits {
        LeafLimits { reserve: LEAF_RESERVE_0_3_3, bytes: LEAF_BYTES_RESERVE_0_3_4, proof_max: None }
    }
    /// The 0.3.4 limits (SPEC-132 at 0.3.4's rows and packages), kept for the
    /// vectors that show what 0.4 restates (SPEC-140).
    pub fn v0_3_4() -> LeafLimits {
        let reserve = (LEAF_PROOF_MAX_A_0_3_4 + LEAF_PROOF_MAX_B_0_3_4 + LEAF_BYTES_RESERVE_0_3_4).div_ceil(1000) * 1000;
        LeafLimits { reserve, bytes: LEAF_BYTES_RESERVE_0_3_4, proof_max: Some((LEAF_PROOF_MAX_A_0_3_4, LEAF_PROOF_MAX_B_0_3_4)) }
    }
}

/// `overhead` is the block's bytes outside its transactions (header, counts).
pub fn check_block_weight(overhead: u64, txs: &[TxWeight]) -> Result<(), WeightError> {
    check_block_weight_with(overhead, txs, LeafLimits::current())
}

/// W1 to W5 with the given leaf limits.
pub fn check_block_weight_with(overhead: u64, txs: &[TxWeight], lim: LeafLimits) -> Result<(), WeightError> {
    let leafish = |t: &TxWeight| matches!(t.kind, TxKind::Leaf | TxKind::ClaimA | TxKind::ClaimB);
    if txs.iter().any(|t| t.proofs.iter().any(|&p| p > PROOF_BYTES_MAX)) {
        return Err(WeightError::ProofSize);
    }
    let bytes = overhead + txs.iter().map(|t| t.bytes).sum::<u64>();
    if bytes > BLOCK_BYTES_MAX {
        return Err(WeightError::BlockBytes);
    }
    if overhead + txs.iter().map(|t| t.weight()).sum::<u64>() > BLOCK_WEIGHT_MAX {
        return Err(WeightError::Weight);
    }
    if txs.iter().any(|t| leafish(t) && t.weight() > lim.reserve) {
        return Err(WeightError::LeafWeight);
    }
    if txs.iter().any(|t| leafish(t) && t.bytes > lim.bytes) {
        return Err(WeightError::LeafBytes);
    }
    if let Some((max_a, max_b)) = lim.proof_max {
        for t in txs {
            let (a, b) = match t.kind {
                TxKind::Leaf => (t.proofs.first(), t.proofs.get(1)),
                TxKind::ClaimA => (t.proofs.first(), None),
                TxKind::ClaimB => (None, t.proofs.first()),
                _ => continue,
            };
            if a.is_some_and(|&p| p > max_a) {
                return Err(WeightError::LeafProofA);
            }
            if b.is_some_and(|&p| p > max_b) {
                return Err(WeightError::LeafProofB);
            }
        }
    }
    let heavy = || txs.iter().filter(|t| matches!(t.kind, TxKind::Bundle | TxKind::RecursionClaim));
    if heavy().map(|t| t.weight()).sum::<u64>() > BLOCK_WEIGHT_MAX - lim.reserve {
        return Err(WeightError::BundleWeight);
    }
    if heavy().map(|t| t.bytes).sum::<u64>() > BLOCK_BYTES_MAX - lim.bytes {
        return Err(WeightError::BundleBytes);
    }
    Ok(())
}
