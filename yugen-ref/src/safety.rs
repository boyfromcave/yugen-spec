//! Integer arithmetic of the consensus safety rules (spec §13.3): the value-cap
//! ratchet, the outflow window, the miner-signalled pause, host-fee
//! attribution and the frozen-mode settlement. No floating point anywhere.

use crate::bundle::Node;
use crate::params::*;

/// §13.3.6, SPEC-46 (model S-7): `cap(h)`, exact doubling every `p` blocks from
/// `c0` at `h0`, linear in between, never above `cmax`; it stops rising at the
/// height `frozen_at` at which frozen mode was entered.
///
/// `cap = X + floor(X * r / p)`, `X = c0 * 2^q`, `q = (h' - h0) div p`,
/// `r = (h' - h0) mod p`, `h' = min(h, frozen_at)`.
pub fn ratchet_cap(h: u32, h0: u32, c0: u64, p: u32, cmax: u64, frozen_at: Option<u32>) -> u64 {
    assert!(p > 0 && c0 <= cmax);
    let h = match frozen_at { Some(f) if f < h => f, _ => h };
    if h <= h0 {
        return c0;
    }
    let (q, r) = ((h - h0) / p, (h - h0) % p);
    if q >= 64 {
        return cmax;
    }
    let x = (c0 as u128) << q;
    if x >= cmax as u128 {
        return cmax;
    }
    let cap = x + x * r as u128 / p as u128;
    cap.min(cmax as u128) as u64
}

/// §13.3.5, SPEC-45 (model S-5): how a proof-based withdrawal of `amount`
/// is treated in a window whose gross outflow so far is `gross` and whose
/// immediate outflow so far is `immediate`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outflow {
    /// Paid at once; counts to the gross and the immediate totals.
    Immediate,
    /// Paid with exit maturity; counts to the gross total.
    Maturing,
    /// Over the window's cap: enters the queue (§13.3.5).
    Queued,
}

pub fn classify_withdrawal(amount: u64, gross: u64, immediate: u64, k: u64, ks: u64, tau: u64) -> Outflow {
    let a = amount as u128;
    if gross as u128 + a > k as u128 {
        return Outflow::Queued;
    }
    if amount <= tau && immediate as u128 + a <= ks as u128 {
        Outflow::Immediate
    } else {
        Outflow::Maturing
    }
}

/// The outflow window of height `h`: `floor((h - h_act) / OUTFLOW_WINDOW)`.
pub fn outflow_window(h: u32, h_act: u32) -> u32 {
    (h - h_act) / OUTFLOW_WINDOW
}

/// §13.3.5: exit maturity of an output; doubled, once and never more (R-34),
/// when the trigger outflow (`trigger_outflow`, since 0.4.3) exceeds
/// `MATURITY_DOUBLE_PERMILLE` of the pool balance at the start of its block.
pub fn maturity_blocks(trailing_gross: u64, pool_balance: u64) -> u32 {
    maturity_blocks_with(trailing_gross as u128, pool_balance, MATURITY_DOUBLE_PERMILLE, EXIT_MATURITY)
}

/// `maturity_blocks` with the trigger's permille and the exit maturity as
/// arguments (the models' units in the 0.4.3 traces): `2 m` when `trigger × 1000
/// > pool_balance × permille`, else `m`.
pub fn maturity_blocks_with(trigger: u128, pool_balance: u64, permille: u64, m: u32) -> u32 {
    if trigger * 1000 > pool_balance as u128 * permille as u128 {
        2 * m
    } else {
        m
    }
}

/// What one block counted to the window's gross outflow `G` (§13.3.5): `counted`
/// is everything counted to `G` in it (proof-based withdrawals, served queue
/// entries, released exit claims, and since 0.4.2 the block's fee excess), of
/// which `excess` is the fee excess.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlockOutflow {
    pub counted: u64,
    pub excess: u64,
}

/// §13.3.5 since 0.4.3 (SPEC-170, SPEC-171; model findings M-1, M-2): the outflow
/// the maturity-doubling trigger reads for an output created in the block at
/// height `h`: what was counted to `G` in the `window` blocks before that block
/// (heights `h − window` to `h − 1`; the output's own block not included), less
/// the fee excess counted to `G` in them. `blocks[i]` is the block at height
/// `first + i`; heights before `first` (before activation) count nothing. A served
/// queue entry's output is created when it is served, so `h` is its serving block.
pub fn trigger_outflow(blocks: &[BlockOutflow], first: u32, h: u32, window: u32) -> u128 {
    trailing(blocks, first, h, window, false)
}

/// The trigger as 0.4.2 wrote it (SPEC-167: the fee excess included), with
/// M-2's window: kept for the vectors that show finding M-1, never a rule.
pub fn trigger_outflow_0_4_2(blocks: &[BlockOutflow], first: u32, h: u32, window: u32) -> u128 {
    trailing(blocks, first, h, window, true)
}

/// The window read with the output's own block included (one of the two
/// readings 0.4.2's text left open, finding M-2): kept for the vectors, never a rule.
pub fn trigger_outflow_own_block(blocks: &[BlockOutflow], first: u32, h: u32, window: u32) -> u128 {
    trailing(blocks, first, h + 1, window, false)
}

fn trailing(blocks: &[BlockOutflow], first: u32, end: u32, window: u32, with_excess: bool) -> u128 {
    let lo = end.saturating_sub(window).max(first);
    (lo..end)
        .filter_map(|x| blocks.get((x - first) as usize))
        .map(|b| (b.counted - if with_excess { 0 } else { b.excess }) as u128)
        .sum()
}

/// §13.3.7, SPEC-47 (models R-8, P-1): the miner-signalled pause.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pause {
    /// First height that is not paused (0: never paused).
    pub end: u32,
    /// First height at which a new pause may start.
    pub cool_end: u32,
}

impl Pause {
    pub fn paused(&self, h: u32) -> bool {
        h < self.end
    }
    /// Applied at height `h` with `tags` = halt tags among the last
    /// `HALT_SIGNAL_WINDOW` coinbases, this block's included.
    pub fn step(&mut self, h: u32, tags: u32) {
        if tags < HALT_SIGNAL_NEED {
            return;
        }
        if self.paused(h) {
            // Renewed; the cool-down always follows the pause's actual end.
            self.end = h + PAUSE_BLOCKS;
            self.cool_end = self.end + PAUSE_COOLDOWN;
        } else if h >= self.cool_end {
            self.end = h + PAUSE_BLOCKS;
            self.cool_end = self.end + PAUSE_COOLDOWN;
        }
    }
    /// §13.3.7 since 0.3 (SPEC-85): a single-system canary accepted at height `h`
    /// pauses the pool from that transaction through height `h + PAUSE_BLOCKS`,
    /// whatever the cool-down; a running pause is never shortened. Since 0.4.1
    /// (SPEC-157, model finding P-2) it leaves `cool_end` as it was, so the
    /// cool-down follows only pauses the miners started or renewed.
    pub fn canary(&mut self, h: u32) {
        self.end = self.end.max(h + PAUSE_BLOCKS + 1);
    }
    /// The canary pause as 0.4 wrote it (`cool_end = end + PAUSE_COOLDOWN`), kept
    /// for the vectors that show finding P-2, never a rule.
    pub fn canary_0_4(&mut self, h: u32) {
        self.end = self.end.max(h + PAUSE_BLOCKS + 1);
        self.cool_end = self.end + PAUSE_COOLDOWN;
    }
    /// Whether the miners' signal at `h` (with `HALT_SIGNAL_NEED` met) starts or
    /// renews a pause; `false` when the cool-down refuses it.
    pub fn signal_accepted(&self, h: u32) -> bool {
        self.paused(h) || h >= self.cool_end
    }
}

/// Maturity counted in unpaused blocks: the first height at which an output
/// created at `created` with maturity `m` is spendable, given the paused
/// heights (P-1: the clock stops while paused).
pub fn mature_at(created: u32, m: u32, paused: &dyn Fn(u32) -> bool) -> u32 {
    let (mut h, mut left) = (created, m);
    while left > 0 {
        h += 1;
        if !paused(h) {
            left -= 1;
        }
    }
    h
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
/// `value = floor(P_s * p / x)` (`hosts` of `fee_outflow` over `block_owed`) and
/// only the positive ones, in first-paid order.
pub fn record_run(owed: &[(Vec<u8>, u64, usize)], values: &[u64]) -> Vec<(Vec<u8>, u64)> {
    owed.iter().zip(values).filter(|(_, &v)| v > 0).map(|(o, &v)| (o.0.clone(), v)).collect()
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

/// §13.3.5 since 0.3 (SPEC-83, model S-5): the window's gross cap `K` and
/// immediate budget `Ks` from `cap` at the first height of the window.
pub fn outflow_caps(cap_at_window_start: u64) -> (u64, u64) {
    let k = (cap_at_window_start as u128 * OUTFLOW_CAP_PERMILLE as u128 / 1000) as u64;
    (k, (k as u128 * OUTFLOW_IMMEDIATE_PERMILLE as u128 / 1000) as u64)
}

/// §13.3.5 since 0.4 (SPEC-148, model O-4): the window's fee budget
/// `Kf = floor(K * OUTFLOW_FEE_PERMILLE / 1000)`, read with `K` at the window's
/// first height.
pub fn fee_budget(k: u64) -> u64 {
    (k as u128 * OUTFLOW_FEE_PERMILLE as u128 / 1000) as u64
}

/// §13.3.5 since 0.4.1 (SPEC-156, model finding O-5): the block's fee budget
/// `kf = floor(Kf / OUTFLOW_WINDOW)`, with `Kf` the window's budget. Every block
/// of a window has the same budget, so no block's miner can spend another's.
pub fn fee_budget_per_block(kf_window: u64) -> u64 {
    kf_window / OUTFLOW_WINDOW as u64
}

/// §13.3.5 since 0.4.2 (SPEC-167, option (v)): the block's excess allowance
/// `af = floor(floor(K * OUTFLOW_FEE_EXCESS_PERMILLE / 1000) / OUTFLOW_WINDOW)`.
pub fn fee_excess_per_block(k: u64) -> u64 {
    ((k as u128 * OUTFLOW_FEE_EXCESS_PERMILLE as u128 / 1000) as u64) / OUTFLOW_WINDOW as u64
}

/// How one block's applied Yugen fees are paid (§13.3.3, §13.3.5 since 0.4.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeeSplit {
    /// `floor(F * CANARY_RESERVE_PERMILLE / 1000)`, to the canary reserve as before.
    pub reserve_share: u64,
    /// The block's fee income `x` (the fees less the reserve share).
    pub income: u64,
    /// `p0 = min(x, kf)`: the part within the block's budget, not counted to `G`.
    pub base: u64,
    /// `e = min(x - p0, af, K - G)`: the excess paid and counted to `G` (SPEC-167).
    pub excess: u64,
    /// `p = p0 + e`: what the coinbase pays out of the pool.
    pub paid: u64,
    /// Each host output, `floor(P_s * p / x)`, in the order of `owed`.
    pub hosts: Vec<u64>,
    /// The miner's part, `p` less the host outputs.
    pub miner: u64,
    /// `x - p`: fee income paid into the canary reserve.
    pub over_budget: u64,
}

/// §13.3.3 and §13.3.5's fee outflow since 0.4.2 (SPEC-156, SPEC-167): `fees`
/// the block's applied Yugen fees, `owed` what §13.3.3 owes each host script
/// (`P_s`), `kf_block` the block's budget `kf`, `af_block` its excess allowance
/// `af`, `k` the window's gross cap and `g` the window's gross outflow `G` after
/// the block's transactions; the excess is added to `g`. With `af_block = 0` it
/// is 0.4.1's rule.
pub fn fee_outflow(fees: u64, owed: &[u64], kf_block: u64, af_block: u64, k: u64, g: &mut u64) -> FeeSplit {
    let reserve_share = (fees as u128 * CANARY_RESERVE_PERMILLE as u128 / 1000) as u64;
    let x = fees - reserve_share;
    assert!(owed.iter().map(|&o| o as u128).sum::<u128>() <= x as u128);
    let base = x.min(kf_block);
    let excess = (x - base).min(af_block).min(k.saturating_sub(*g));
    *g += excess;
    let p = base + excess;
    let hosts: Vec<u64> = owed.iter().map(|&o| if x == 0 { 0 } else { (o as u128 * p as u128 / x as u128) as u64 }).collect();
    let miner = p - hosts.iter().sum::<u64>();
    FeeSplit { reserve_share, income: x, base, excess, paid: p, hosts, miner, over_budget: x - p }
}

/// 0.4.1's rule (`p = min(x, kf)`, nothing counted to `G`), for the tests and
/// vectors that compare with it.
pub fn fee_outflow_0_4_1(fees: u64, owed: &[u64], kf_block: u64) -> FeeSplit {
    let mut g = 0;
    fee_outflow(fees, owed, kf_block, 0, 0, &mut g)
}

/// 0.4's rule (one budget a window, `p = min(x, Kf - F_w)`), kept for the
/// vectors that show finding O-5, never a rule. Returns `p`.
pub fn fee_paid_0_4(income: u64, kf_window: u64, window_paid: u64) -> u64 {
    income.min(kf_window.saturating_sub(window_paid))
}

/// First height of the outflow window that holds `h`.
pub fn window_start(h: u32, h_act: u32) -> u32 {
    h_act + outflow_window(h, h_act) * OUTFLOW_WINDOW
}

/// §13.3.4 (SPEC-84, review R-15): what a canary's finder is entitled to,
/// `max(min, floor(pool * permille / 1000))`.
pub fn bounty_entitlement(pool_balance: u64, permille: u64, min: u64) -> u64 {
    min.max((pool_balance as u128 * permille as u128 / 1000) as u64)
}

/// §13.3.4 since 0.3.1 (SPEC-105, model I-1): the part of an entitlement paid at
/// the claim transaction, `now = min(at_claim, entitlement)`, and the deferred
/// part, a bounty claim paid at a frozen-mode settlement net of `λ` times the
/// over-claim, or (pausing canaries) by the release that confirms the break.
/// `at_claim` is the claim's transparent output total, at most
/// `BOUNTY_AT_CLAIM` (for the funded note, its exempt withdrawal, also `BOUNTY_AT_CLAIM`).
pub fn bounty_split(entitlement: u64, at_claim: u64) -> (u64, u64) {
    let now = at_claim.min(entitlement);
    (now, entitlement - now)
}

/// §13.3.9 since 0.3.4 (SPEC-129, model finding I-2): the settlement bounty
/// shared among the bounty claims in firing order:
/// `max(0, min(sum, available) - λ * over)`, capped by its sources first and
/// netted after, each claim in full until it runs out. `available` is what the
/// bounty sources hold (the canary-root output's rest, the canary reserve's
/// free part, then the pool's remainder after every claim). 0.3.1 to 0.3.3
/// netted first (`min(max(0, sum - λ * over), available)`): once the sources
/// held less than the claims, a theft of up to `(sum - available) / λ` was
/// netted against value the sources could not pay and cost the finder nothing.
pub fn bounty_shares(claims: &[u64], over_claim: u128, lambda: u64, available: u128) -> Vec<u64> {
    let total: u128 = claims.iter().map(|&c| c as u128).sum();
    let mut left = total.min(available).saturating_sub(over_claim.saturating_mul(lambda as u128)) as u64;
    claims
        .iter()
        .map(|&c| {
            let x = c.min(left);
            left -= x;
            x
        })
        .collect()
}

/// What a finder who took `stolen` from the pool before firing receives in
/// all (SPEC-105, SPEC-129): the theft, the part paid at the claim and the
/// deferred part, capped by what the bounty sources hold (`sources`) and then
/// net of `λ` times the over-claim measured at settlement (`measured`, which
/// is `stolen` less the honest value that is never claimed).
pub fn finder_payoff(stolen: u128, measured: u128, entitlement: u64, at_claim: u64, lambda: u64, sources: u128) -> u128 {
    let (now, later) = bounty_split(entitlement, at_claim);
    stolen + now as u128 + (later as u128).min(sources).saturating_sub(measured.saturating_mul(lambda as u128))
}

/// The same payoff under the 0.3.1 to 0.3.3 order (net, then cap): kept for
/// the vectors that show finding I-2, never a node rule.
pub fn finder_payoff_netted_first(stolen: u128, measured: u128, entitlement: u64, at_claim: u64, lambda: u64, sources: u128) -> u128 {
    let (now, later) = bounty_split(entitlement, at_claim);
    stolen + now as u128 + (later as u128).saturating_sub(measured.saturating_mul(lambda as u128)).min(sources)
}

/// §13.3.9 since 0.3.4 (SPEC-131): the over-claim the settlement measures,
/// `O = max(0, V + CANARY_VALUE × [nf* not in the nullifier set] − B_f)`.
/// Since SPEC-127 the pool holds the funded canary note's value from
/// activation; while the note is unspent nobody can claim it, so without the
/// term it would sit in `B_f` as honest value never claimed and hide a theft of
/// up to `CANARY_VALUE` from `O`.
pub fn over_claim(total_face: u128, balance_at_freeze: u64, funded_note_unspent: bool) -> u128 {
    let unspent = if funded_note_unspent { CANARY_VALUE as u128 } else { 0 };
    (total_face + unspent).saturating_sub(balance_at_freeze as u128)
}

/// §13.3.2 since 0.3.4 (SPEC-127, model finding K-2): the pool balance at
/// activation. The activation block appends the funded canary note (leaf 0)
/// and deposits its value from the activation parameters' funding, so that
/// `Σ S = B − (exits accepted but not yet released)` holds from activation
/// (Theorem V′). 0.3.1 to 0.3.3 left `B` without it: the note's spend then
/// paid its finder from honest value, and its output notes were claims on
/// value the pool never held.
pub fn pool_balance_at_activation() -> u64 {
    CANARY_VALUE
}

/// The sources of a freezing canary's deferred bounty outside the pool at
/// activation (§13.3.4, SPEC-130): the canary-root output's rest after its
/// claim and the canary reserve's free part with no pausing canary fired,
/// `(CANARY_ROOT_BOUNTY − BOUNTY_AT_CLAIM) + (CANARY_RESERVE_INIT − 4 × BOUNTY_AT_CLAIM)`.
pub fn bounty_sources_at_activation() -> u64 {
    (CANARY_ROOT_BOUNTY - BOUNTY_AT_CLAIM) + (CANARY_RESERVE_INIT - 4 * BOUNTY_AT_CLAIM)
}

/// §13.3.4 since 0.3.4 (SPEC-130, model finding I-3): the incentive region at
/// one point. A forger who broke both systems with the pool at `pool` under the
/// value cap `cap` has spent at most `q` after `windows` outflow windows of
/// quiet theft; firing the canary root at once pays `now` plus `d` beyond it.
/// Firing at once dominates every quiet theft up to `windows` windows iff
/// `r1 && r2 && r3`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region {
    /// `Q(N) = min(B, N·Ks + max(0, N − m)·(K − Ks))`, `m = ceil(EXIT_MATURITY / OUTFLOW_WINDOW)`.
    pub q: u128,
    /// `E = max(BOUNTY_MIN, floor(B × BOUNTY_FREEZE_PERMILLE / 1000))`.
    pub entitlement: u64,
    /// `D = min(E − n, A + L)`, `n = min(BOUNTY_AT_CLAIM, E)`.
    pub d: u128,
    /// (R1) `Q(N) ≤ D`.
    pub r1: bool,
    /// (R2) `L = 0` or `E − n ≥ A + L`.
    pub r2: bool,
    /// (R3) `λ ≥ 1`, or `Q(N) ≤ L` with the sources binding (`E − n ≥ A + L`).
    pub r3: bool,
}

impl Region {
    pub fn holds(&self) -> bool {
        self.r1 && self.r2 && self.r3
    }
}

/// The parameters the region reads, as permille and windows, so that
/// calibration points can be evaluated beside the provisional values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegionParams {
    /// `OUTFLOW_CAP_PERMILLE` (`κ`).
    pub kp: u64,
    /// `OUTFLOW_IMMEDIATE_PERMILLE` (`ι`).
    pub ip: u64,
    /// `BOUNTY_FREEZE_PERMILLE` (`σ`).
    pub sp: u64,
    /// `m = ceil(EXIT_MATURITY / OUTFLOW_WINDOW)`, maturity in windows.
    pub m: u32,
    /// `λ = BOUNTY_NET_LAMBDA`.
    pub lambda: u64,
}

impl RegionParams {
    /// The provisional values of §13.3.1.
    pub fn provisional() -> RegionParams {
        RegionParams {
            kp: OUTFLOW_CAP_PERMILLE,
            ip: OUTFLOW_IMMEDIATE_PERMILLE,
            sp: BOUNTY_FREEZE_PERMILLE,
            m: EXIT_MATURITY.div_ceil(OUTFLOW_WINDOW),
            lambda: BOUNTY_NET_LAMBDA,
        }
    }
}

/// `cap`: the value cap `c` (constant over the horizon); `pool`: `B`;
/// `windows`: `N`; `unclaimed`: `L`; `sources`: `A`, the bounty sources
/// outside the pool. `BOUNTY_MIN` and `BOUNTY_AT_CLAIM` are the constants.
pub fn incentive_region(cap: u64, pool: u64, windows: u32, unclaimed: u64, sources: u64, p: RegionParams) -> Region {
    let k = (cap as u128 * p.kp as u128 / 1000) as u64;
    let ks = (k as u128 * p.ip as u128 / 1000) as u64;
    let q = (pool as u128).min(windows as u128 * ks as u128 + windows.saturating_sub(p.m) as u128 * (k - ks) as u128);
    let e = bounty_entitlement(pool, p.sp, BOUNTY_MIN);
    let n = BOUNTY_AT_CLAIM.min(e);
    let bc = (e - n) as u128;
    let al = sources as u128 + unclaimed as u128;
    let d = bc.min(al);
    let binds = bc >= al;
    Region {
        q,
        entitlement: e,
        d,
        r1: q <= d,
        r2: unclaimed == 0 || binds,
        r3: p.lambda >= 1 || (q <= unclaimed as u128 && binds),
    }
}

/// §13.3.4 since 0.3.1 (SPEC-107): the spend of the funded canary note withdraws
/// exactly `BOUNTY_AT_CLAIM`, the amount every canary pays at its transaction;
/// only that withdrawal is exempt from the outflow cap, exit maturity and
/// voiding. (0.3 required "at least `CANARY_VALUE`" with no upper limit, which
/// let a forger who can spend the note withdraw the whole pool, exempt, in the
/// transaction that freezes it.) The rest of the note's value stays in the pool
/// in the transfer's output notes, claimable in the frozen-mode settlement.
pub fn funded_note_withdrawal_ok(vb_out: u64) -> bool {
    vb_out == BOUNTY_AT_CLAIM
}

/// §13.3.4 since 0.3.1 (SPEC-106): the canary reserve, outside the pool. It
/// starts at `CANARY_RESERVE_INIT`, accrues `CANARY_RESERVE_PERMILLE` of each
/// block's applied Yugen fees, and keeps back `BOUNTY_AT_CLAIM` for every
/// pausing canary that has not fired, so that each claim can be paid at its
/// transaction whatever was paid before.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CanaryReserve {
    pub balance: u64,
    /// Pausing canaries (A, B, recursion A, recursion B) not yet fired.
    pub unfired: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReserveError {
    /// The claim asks for more than `BOUNTY_AT_CLAIM`, or less than `CANARY_CLAIM_MIN`.
    ClaimAmount,
    /// All four pausing canaries have fired.
    NoneLeft,
}

impl Default for CanaryReserve {
    fn default() -> Self {
        CanaryReserve { balance: CANARY_RESERVE_INIT, unfired: 4 }
    }
}

impl CanaryReserve {
    /// The share of a block's applied fees `fees` that goes to the reserve; the
    /// coinbase's Yugen fee income is the fees less this and the host payouts.
    pub fn accrue(&mut self, fees: u64) -> u64 {
        let x = (fees as u128 * CANARY_RESERVE_PERMILLE as u128 / 1000) as u64;
        self.balance += x;
        x
    }
    /// What the reserve may pay beyond the amounts kept back for unfired canaries.
    pub fn free(&self) -> u64 {
        self.balance.saturating_sub(self.unfired as u64 * BOUNTY_AT_CLAIM)
    }
    /// A pausing canary's claim at its transaction: `claimed` is its output total.
    pub fn pay_claim(&mut self, claimed: u64) -> Result<u64, ReserveError> {
        if self.unfired == 0 {
            return Err(ReserveError::NoneLeft);
        }
        if !(CANARY_CLAIM_MIN..=BOUNTY_AT_CLAIM).contains(&claimed) {
            return Err(ReserveError::ClaimAmount);
        }
        self.unfired -= 1;
        self.balance -= claimed;
        Ok(claimed)
    }
    /// §13.3.4 since 0.4.2 (SPEC-164): the clear of a fired pausing canary's record
    /// at a network upgrade's activation height re-arms it: `unfired` rises by one,
    /// and the upgrade's activation funding brings the reserve up to `unfired ×
    /// BOUNTY_AT_CLAIM` if it is below (returned: the amount funded), before any
    /// deferred bounty claim is paid from the free part.
    pub fn rearm(&mut self) -> u64 {
        self.unfired += 1;
        let fund = (self.unfired as u64 * BOUNTY_AT_CLAIM).saturating_sub(self.balance);
        self.balance += fund;
        fund
    }
    /// A confirming release, or a settlement: pays up to `owed` from the free part.
    pub fn pay_deferred(&mut self, owed: u64) -> u64 {
        let x = owed.min(self.free());
        self.balance -= x;
        x
    }
}

/// §13.2.1 since 0.3.1 (SPEC-102, model K-1): what an accepted single-system
/// canary claim does. A claim against one system while the other system's
/// claim stands (not cleared by a release) shows both leaf systems broken and
/// freezes the pool; otherwise it pauses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CanaryEffect {
    Pause,
    Freeze,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SystemCanaries {
    /// A claim of system A (index 0) or B (index 1) was accepted.
    pub fired: [bool; 2],
    /// The break it shows still stands: a release that replaces the system clears it.
    pub standing: [bool; 2],
}

impl SystemCanaries {
    /// `system` is 0 for A, 1 for B. `None`: invalid (that system's claim was accepted before).
    pub fn accept(&mut self, system: usize) -> Option<CanaryEffect> {
        if self.fired[system] {
            return None;
        }
        self.fired[system] = true;
        self.standing[system] = true;
        Some(if self.standing[1 - system] { CanaryEffect::Freeze } else { CanaryEffect::Pause })
    }
    /// The clear of `system`'s record at the activation height of a network
    /// upgrade (a release that replaces the system). It clears the standing break
    /// and, since 0.4.2 (SPEC-163, model finding R-1), re-arms the canary: "no
    /// claim of that system was accepted before" reads "since its record was last
    /// cleared", so a break of the replacing system is detected again. Returns
    /// whether the canary had fired (the reserve then keeps its amount back again,
    /// `CanaryReserve::rearm`, SPEC-164). 0.4.1's reference cleared `standing` only.
    pub fn release(&mut self, system: usize) -> bool {
        let was = self.fired[system];
        self.standing[system] = false;
        self.fired[system] = false;
        was
    }
}

/// Why a single-system canary claim is refused (§13.2.1 since 0.4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimReject {
    /// Its anchor height is not valid in the block (§8.1): `1 ≤ h − a ≤ window` fails.
    Anchor,
    /// It was computed under another `BRANCH_ID` than the one in effect at the
    /// block's height: its transfer hash, so `m` (P7), differs, and its proof does
    /// not verify (§7.2, §7.3). The node does not compare branch identifiers; the
    /// reference names the cause.
    Branch,
    /// The anchor-height floor (the models' `anchorfloor` candidate, never a rule):
    /// the anchor height is below the height of the system's last clear.
    AnchorFloor,
    /// A claim of that system was accepted since its record was last cleared.
    AcceptedBefore,
    /// The pool is frozen.
    Frozen,
}

/// The release rule under which a trace is evaluated (`safety.json` kind
/// `canary-release-trace`). Only `Branch` is a rule; the others are the models'
/// `ReleaseRule` configurations, kept to show finding R-1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseRule {
    /// 0.4.2 (SPEC-163): a record is cleared only at a network upgrade's activation
    /// height, and every upgrade has a `BRANCH_ID` no earlier one used.
    Branch,
    /// The release rule not followed: a clear that changes neither transport nor `BRANCH_ID`.
    Unenforced,
    /// The release rule replaced by an anchor-height floor alone, with no change of
    /// `BRANCH_ID` (insufficient: a held claim can carry an anchor at or above the clear).
    AnchorFloor,
}

/// §13.2.1 and §13.3.7 since 0.4.2 (SPEC-163, model finding R-1): the single-system
/// canaries across network upgrades, with the canary pause, in units of the
/// caller's choosing (`window` for `ANCHOR_WINDOW`, `pause_blocks` for
/// `PAUSE_BLOCKS`). The miners' signal is left out, as in the models'
/// `ReleaseRule`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CanaryUpgrades {
    pub canaries: SystemCanaries,
    /// The `BRANCH_ID` in effect at the next block.
    pub branch: u32,
    /// Height of each system's last clear (0: never).
    pub cleared_at: [u32; 2],
    /// First height that is not paused.
    pub pause_end: u32,
    pub frozen: bool,
    pub window: u32,
    pub pause_blocks: u32,
    pub rule: ReleaseRule,
}

impl CanaryUpgrades {
    pub fn new(branch: u32, window: u32, pause_blocks: u32, rule: ReleaseRule) -> Self {
        CanaryUpgrades { canaries: SystemCanaries::default(), branch, cleared_at: [0; 2], pause_end: 0, frozen: false, window, pause_blocks, rule }
    }
    /// A network upgrade activating at height `h`: from `h` on the `BRANCH_ID` is
    /// `branch`, and the records of the systems in `clear` are cleared before the
    /// block's transactions. Only under `Branch` does the identifier change: since
    /// 0.4.3 (finding V-4) `AnchorFloor` is the floor alone, option (b) of SPEC-163,
    /// so that its traces show the floor is not sufficient (0.4.2 changed the
    /// identifier under it too, and its traces showed the floor as if it worked).
    /// Returns, per system, whether a fired canary was re-armed.
    pub fn upgrade(&mut self, h: u32, branch: u32, clear: [bool; 2]) -> [bool; 2] {
        if self.rule == ReleaseRule::Branch {
            self.branch = branch;
        }
        let mut re = [false; 2];
        for s in 0..2 {
            if clear[s] {
                re[s] = self.canaries.release(s);
                self.cleared_at[s] = h;
            }
        }
        re
    }
    /// A system `system` claim computed for anchor height `anchor` under `branch`,
    /// in a block at height `h`.
    pub fn claim(&mut self, h: u32, system: usize, anchor: u32, branch: u32) -> Result<CanaryEffect, ClaimReject> {
        if self.frozen {
            return Err(ClaimReject::Frozen);
        }
        if !(anchor < h && h - anchor <= self.window) {
            return Err(ClaimReject::Anchor);
        }
        if branch != self.branch {
            return Err(ClaimReject::Branch);
        }
        if self.rule == ReleaseRule::AnchorFloor && anchor < self.cleared_at[system] {
            return Err(ClaimReject::AnchorFloor);
        }
        let e = self.canaries.accept(system).ok_or(ClaimReject::AcceptedBefore)?;
        match e {
            CanaryEffect::Pause => self.pause_end = self.pause_end.max(h + self.pause_blocks + 1),
            CanaryEffect::Freeze => self.frozen = true,
        }
        Ok(e)
    }
}

/// §13.3.5 since 0.4 (SPEC-101, SPEC-128, SPEC-148; models O-2, O-3, O-4): the
/// bound on what a forger who broke both systems at height `a` extracts before a
/// freeze by a transaction of the block at height `e`, summed per window with
/// each window's own `K`, `Ks` and `Kf` (`k_of(w)` gives `(K, Ks)` of window `w`,
/// `Kf = fee_budget(K)`):
///
/// `Σ_{W(a, e+1)} Ks + Σ_{W(a, E_m)} (K − Ks + Kf) + BOUNTY_AT_CLAIM·[funded note fired]`
///
/// with `E_m = min(e + 1, e_last + 1)`, `e_last` the last creation height whose
/// maturity ends at or before `e` (`None`: no such height, `E_m` = `a`). Fee
/// income matures and is voided like a withdrawal, and the pool pays at most
/// `Kf` of it a window, so it enters as `Kf` over the windows of `[a, E_m)`; 0.3.4
/// wrote `φ·max(0, E_m − a)` with `φ` undefined (`extraction_bound_0_3_4`).
pub fn extraction_bound(a: u32, e: u32, e_last: Option<u32>, h_act: u32, k_of: &dyn Fn(u32) -> (u64, u64), funded_fired: bool) -> u128 {
    let windows = |b: u32| if b > a { outflow_window(a, h_act)..=outflow_window(b - 1, h_act) } else { 1..=0 };
    let e_m = e_last.map_or(a, |x| (e + 1).min(x + 1));
    let s1: u128 = windows(e + 1).map(|w| k_of(w).1 as u128).sum();
    let s2: u128 = windows(e_m).map(|w| { let (k, ks) = k_of(w); (k - ks) as u128 + fee_budget(k) as u128 }).sum();
    let exempt = if funded_fired { BOUNTY_AT_CLAIM as u128 } else { 0 };
    s1 + s2 + exempt
}

/// The bound as 0.3.4 wrote it, with `phi` the fee income per block: kept for
/// the vectors, never a rule.
pub fn extraction_bound_0_3_4(a: u32, e: u32, e_last: Option<u32>, h_act: u32, k_of: &dyn Fn(u32) -> (u64, u64), phi: u64, funded_fired: bool) -> u128 {
    // The 0.4 bound without its fee term, plus 0.3.4's phi term.
    let span = e_last.map_or(a, |x| (e + 1).min(x + 1));
    extraction_bound(a, e, e_last, h_act, k_of, funded_fired) - fee_term(a, span, h_act, k_of) + phi as u128 * span.saturating_sub(a) as u128
}

/// `Σ_{w ∈ W(a, e_m)} Kf(w)`, the fee term of the 0.4 bound.
pub fn fee_term(a: u32, e_m: u32, h_act: u32, k_of: &dyn Fn(u32) -> (u64, u64)) -> u128 {
    if e_m <= a {
        return 0;
    }
    (outflow_window(a, h_act)..=outflow_window(e_m - 1, h_act)).map(|w| fee_budget(k_of(w).0) as u128).sum()
}

/// The bound as 0.3.1 to 0.3.3 wrote it (windows over `[a, e)`, `E_m = min(e, e')`
/// with `e'` the last creation height whose maturity ends before `e`, no
/// exempt withdrawal): kept for the vectors that show finding O-3, never a rule.
pub fn extraction_bound_0_3_3(a: u32, e: u32, e_before: Option<u32>, h_act: u32, k_of: &dyn Fn(u32) -> (u64, u64), phi: u64) -> u128 {
    let windows = |b: u32| if b > a { outflow_window(a, h_act)..=outflow_window(b - 1, h_act) } else { 1..=0 };
    let e_m = e_before.map_or(a, |x| e.min(x));
    let s1: u128 = windows(e).map(|w| k_of(w).1 as u128).sum();
    let s2: u128 = windows(e_m).map(|w| { let (k, ks) = k_of(w); (k - ks) as u128 }).sum();
    s1 + s2 + phi as u128 * e_m.saturating_sub(a) as u128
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

/// §13.3.9, SPEC-49 (model E-6): one frozen-mode claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrozenClaim {
    /// Face value: the note's value, or the voided withdrawal's amount.
    pub value: u64,
    /// Creation height of the note or withdrawal; heights at or after the
    /// cut-off are all in the junior bucket `cutoff`.
    pub created: u32,
    /// Revealed after the claim window: paid in the second round.
    pub late: bool,
}

/// Settlement: round 1 (claims in the window), then round 2 (late claims),
/// each by bucket in increasing order, a bucket in full when the remaining
/// balance covers it and otherwise pro rata (floor), after which nothing more is
/// paid. Returns `(paid per claim, remainder R, over-claim)`, the over-claim
/// being `max(0, total face value - balance)` (§13.3.9). The bounty is paid
/// afterwards by `bounty_shares` (SPEC-105).
pub fn settle_frozen(balance: u64, cutoff: u32, claims: &[FrozenClaim]) -> (Vec<u64>, u64, u128) {
    let bucket = |c: &FrozenClaim| c.created.min(cutoff);
    let total: u128 = claims.iter().map(|c| c.value as u128).sum();
    let over = total.saturating_sub(balance as u128);
    let mut paid = vec![0u64; claims.len()];
    let mut bal = balance as u128;
    for late in [false, true] {
        let mut buckets: Vec<u32> = claims.iter().filter(|c| c.late == late).map(bucket).collect();
        buckets.sort_unstable();
        buckets.dedup();
        for b in buckets {
            let idx: Vec<usize> = (0..claims.len()).filter(|&i| claims[i].late == late && bucket(&claims[i]) == b).collect();
            let v: u128 = idx.iter().map(|&i| claims[i].value as u128).sum();
            if v <= bal {
                for &i in &idx {
                    paid[i] = claims[i].value;
                }
                bal -= v;
            } else {
                let mut tot = 0u128;
                for &i in &idx {
                    let x = claims[i].value as u128 * bal / v;
                    paid[i] = x as u64;
                    tot += x;
                }
                // The bucket that cannot be paid in full exhausts the balance: the
                // rounding remainder (fewer zatoshi than the bucket has claims)
                // stays in the pool and is never paid to a younger bucket.
                debug_assert!(bal - tot < idx.len() as u128);
                bal = 0;
            }
        }
    }
    (paid, bal as u64, over)
}
