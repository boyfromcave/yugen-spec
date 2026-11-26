# Yugen step 0.7: model-checking findings

Provenance: each finding is labelled in its section or, for those before 0.3.1, in "Provenance of the earlier findings" at the end.

These are models of the mechanisms that carry no zero-knowledge proof: the turnstile, frozen mode, the pause, maturity, the outflow cap, the ratchet, the canaries and the hash-only exit. They are checked against plan revision 6, against the step 0.9 review's proposed fixes, and against yugen-spec version 0 (§13.1, SPEC-28 to SPEC-30). `make check` runs both checkers; traces go to `out/`.

## Method

There are two independent checkers.

1. **`models/mc.py`**: a breadth-first explicit-state checker in stdlib Python.
   - It checks state invariants, action properties and AG EF goals (used for "honest value is never locked forever" and "no livelock").
   - Each counterexample it prints is a shortest trace.
   - Every configuration declares its expected outcome. A plan configuration must reproduce exactly its finding; a fixed configuration must be clean.
2. **TLC**: TLC2 2026.11.15 from tla2tools v1.8.0, on Temurin 21.0.13.1, both unpacked under `tools/` (gitignored, nothing installed system-wide).
   - It runs the TLA+ encodings in `tla/`.
   - `tla/tlc.py` checks each invariant in its own run. TLC reports a violating state only against the first invariant it breaks, so a combined run can hide violations.
   - It compares the violated set and, where the encodings are meant to be identical, the distinct-state count with the Python checker. Any difference fails `make check`.

| Model (TLC) | Python states | TLC states | Verdict |
|---|---:|---:|---|
| Turnstile fixed | 19,908 | 19,908 | both clean |
| Turnstile fixed-hosts | 195 | 195 | both clean |
| Turnstile plan T-1, T-2, T-3 | violations | violations | same sets |
| Safety fixed, no pause | 33,139 | 33,139 | both clean |
| Safety net cap with immediate budget | 35,681 | 35,681 | both clean |
| Safety fixed with R-8 pause, clock stopped | — | 42,938 | clean (TLC only) |
| Safety pause, clock running (P-1) | violation | violation | same |
| ExitPayout fixed (E-6 rule) | 318 | 318 | both clean |
| ExitPayout review R-4 + R-13 | violations | violations | same sets |
| ExitSpec fixed | 31,855 | 31,855 | both clean |
| ExitSpec twin (X-1), reorg (E-3) | violations | violations | same sets |

Hashes are free constructors and parameters are scaled down. The scaled parameters:
- miner signal: S and need;
- maturity: M;
- outflow window and cap: Wn and K;
- immediate budget: Ks;
- reorg depth: D, which is 2 or 3 standing for 99;
- reveal minimum: R.

Results are exhaustive only within those bounds.

## Results (Python checker; TLC rows above)

| Configuration | States | Result |
|---|---:|---|
| turnstile/plan-dup-nullifier (T-1) | 28 | counterexample |
| turnstile/plan-undo-by-contents (T-2) | 682 | counterexample |
| turnstile/plan-host-overlap (T-3) | 645 | counterexample |
| turnstile/fixed; fixed-hosts | 19,908; 195 | clean |
| safety/freeze plan S-1, S-2, S-3, S-4 | 164; 132,261; 227,752; 433,157 | counterexamples |
| safety/freeze fixed (five scopes), review R-9 | 126 to 502,067; 444,314 | clean |
| safety/extract plan S-5a, S-5b, S-5c | 1,907; 2,511; 3,475 | counterexamples |
| safety/extract fixed | 33,139 | clean (stated bound) |
| safety/starve plan S-6 | 51 | counterexample |
| safety/starve money attacker (plan, fixed) | 244; 130 | clean |
| safety/starve fixed-forger | 90 | counterexample, expected (residual) |
| safety/pause plan R-8; review fix | 3,344; 6,118 | counterexample; clean |
| safety/pause-clock, clock runs (P-1); clock stops | 51,032; 47,843 | counterexample; clean |
| safety/queue Q-1; fixed; FIFO delay; money attacker | 935; 719; 1,121; 59 | counterexample; clean; clean; clean |
| ratchet: step formula, double-precision formula (S-7); integer formula | function | counterexamples; clean |
| maturity doubling, repeated (R-34); capped | function | unbounded; at most 2,304 blocks |
| exit/normal plan E-1, E-2, R-3, R-1 | 18,790 to 303,698 | counterexamples |
| exit/normal review E-3, E-8 | 109,087; 202,611 | counterexamples |
| exit/normal fixed; fixed with a proof spend | 215,147; 106,703 | clean |
| exit/frozen plan E-4/E-5; review E-6 | 318; 318 | counterexamples |
| exit/frozen fixed | 318 | clean |
| exit/frozen incentive E-7 (review, fixed) | 1,300 each | counterexample (residual) |
| exit/spec, R = 16 inside reorg depth (E-3 on SPEC-30) | 3,783 | counterexample |
| exit/spec, censorship, R > D (E-8 on SPEC-29) | 3,172 | clean |
| exit/spec as written, R > D (payer, reorg, censorship, livelock) | 10,116 | clean |
| exit/spec X-1, X-2, X-3 | 79; 73; 181 | counterexamples |
| exit/spec fixed (all adversaries) | 487,113 | clean |
| canary plan (R-1, R-2), plan forger (R-14), C-1 | 7; 11; 7 | counterexamples |
| canary fixed | 3; 7 | clean |

## Findings against the plan (accepted by the lead architect)

**T-1. One note spent twice in one transfer.**
- Trace: deposit 1, then a transfer whose two spends are the same note. The pool then holds 1 in notes against a balance of 0.
- Cause: the skip rule never compares a transfer's own two nullifiers with each other.
- Fix: `nf_1 ≠ nf_2` is required, and a transfer that breaks it is invalid. This matches Sapling's `bad-spend-description-nullifiers-duplicate` (`ref/ycash6/src/main.cpp:1698`).

**T-2. Reorg undo by transaction contents.**
- Trace:
  - a block spends note 0.0;
  - a bundle re-spends 0.0, which is skipped, and spends 1.0;
  - disconnecting the bundle's block also unsets 0.0's nullifier.
- Cause: Sapling's `DisconnectBlock` unsets every nullifier of every transaction (`ref/ycash6/src/main.cpp:3031`). That includes the nullifier of a skipped transfer, which belongs to an earlier block.
- Fix: the block undo data records the applied set (nullifiers, commitments, fees), and disconnect replays only that.

**T-3. Overlapping host-fee entries.**
- Trace: three entries over one range are paid 3 from a fee of 2, and YEC outside the pool reaches 5 of an issued 4.
- Fix: entries must have ascending, disjoint ranges, and the sum of host payouts must not exceed the applied fees.

**S-1.** Frozen mode must take effect at the canary transaction, not at the end of its block.

**S-2.** An exit voided by a signal freeze became spendable when the signal lapsed. Voiding must be an irreversible state change kept in undo data. For the signal itself this is superseded by R-8.

**S-3.** A voided honest exit was lost; it now becomes a claim (see E-6).

**S-4.** Pool-funded vaults versus exit maturity. The review's R-9 fix checks clean.

**S-5. The extraction bound, and three ways the plan's caps missed it.** Checked bound:

`extracted ≤ Ks·nw(a,E) + (K−Ks)·nw(a,Em) + φ·max(0, Em−a)`

where:
- `a` is the break height;
- `E` is the freeze height, or now;
- `Em = min(E, now−M, E−M+1)`;
- `nw(x, y)` is the number of outflow windows touched by `[x, y)`.

The three gaps:
- **S-5a: splitting withdrawals defeats maturity.** Fix: a per-window immediate budget Ks. Every withdrawal beyond it matures and can be voided, whatever its size.
- **S-5b: a net cap lends honest deposits to the thief.** Fix: the cap counts gross outflow.
- **S-5c: pool-paid coinbase fees are an uncapped exit.** Fix: they mature and can be voided.
- Unit mismatch: SQ-11 sets both the outflow cap and C0 at 0.1% of supply. State K and Ks as fractions of `cap(h)` instead.

**S-6.** A forger can starve honest small withdrawals, and no rule based on withdrawal size can prevent it. A gross cap holds against an attacker without a forgery whose capital is below K − Ks. Against a forger, the answers are the freeze and the FIFO queue.

**S-7. The ratchet formula.**
- In double precision it disagrees with the exact floor at 10 of about 29,600 sampled mainnet-like heights, and libm results are not guaranteed identical across platforms.
- The doubling-per-period step version opens a whole period's headroom in one block.
- Fix: `cap = min(Cmax, X + floor(X·r/P))` with `X = C0·2^q`.
  - It is integer-only, monotone, exact at period boundaries, and rises by at most ceil(cap/P) per block.
  - It is checked over 3 mainnet-like periods.

**E-1 / E-3. Reveals inside the reorg depth can be front-run.**
- The adversary reads the reveal from the mempool, reorgs out the honest commitment and mines its own commitment first.
- Fix: the minimum reveal delay must exceed the reorg depth.

**E-2.** An observer can pre-commit a sibling note at the same address. The registry closes this.

**E-8.** Censoring the owner's first reveal let a former sender capture a registry set by the first reveal. Fix: the registry follows the earliest commitment. SPEC-29 adopts this, and the model of the specification confirms it closes E-8.

**E-4 / E-5. Frozen-mode payout overpays and strands value.**
- Pro rata over the remaining balance can pay a note more than its face value.
- A late claim gets nothing while value remains.
- Fix: cap each claim at face value, keep claims open in later windows, and floor each payout.

**E-6. R-4 + R-13 as proposed pays one note twice.**
- Trace: a note withdrawn after the cut-off is rolled back and claims again; Bob, who held 2, receives 1.
- The same happens with a voided withdrawal, and along any chain of post-cut-off transfers that ends in a payout.
- Fix (checked in both checkers):
  - no rollback;
  - every unspent note claims in its creation-height bucket;
  - all notes created after the cut-off form one junior bucket, paid last;
  - a voided withdrawal claims in its creation bucket;
  - claims are capped at face value, late claims are paid from what remains, and payouts are floored.

**E-7. Residual: seniority rewards a patient forger.**
- An undetected forgery older than honest notes that have since been spent onward is paid ahead of their outputs.
- No payout rule can close this, because exits cannot tell forged openings from honest ones.
- Mitigation: R-15, and size the bounty against `cap(h)`.

**Q-1.** The R-16 queue must be voided at a freeze, with honest queued entries becoming claims. With that fix, the FIFO queue bounds the honest delay at (value queued ahead) / K windows.

**C-1.** The R-2 canary-root claim must not debit the pool.

**P-1. The maturity clock during a pause.**
- Trace: an exit is created, a pause starts and lasts 3 blocks, the pause ends, and the exit is spent with 1 unpaused block of maturity out of M = 3.
- Fix: maturity counts only unpaused blocks. Checked in both checkers.

## Findings against yugen-spec version 0 (§13.1, SPEC-28 to SPEC-30)

The specification's rules were checked against these adversaries: a former payer who knows a sibling's opening, a mempool-reading block producer, reorgs up to depth D, censorship, commit spam, wrong-tag copies and third-party refreshes.

What holds once the reveal minimum exceeds the reorg depth:
- No theft by a former payer.
- No double payout.
- No livelock between replace-and-void and re-reveal: the AG EF check that both honest notes can still be paid is clean.
- SPEC-29 resolves E-8.

What fails:

**E-3 on SPEC-30.** `EXIT_REVEAL_MIN = 16` is below the reorg depth of 99.
- Trace (scaled R = 2, D = 3):
  - Alice commits n1 and n2;
  - her reveal of n1 is broadcast;
  - the adversary reorgs out 2 blocks;
  - it mines `commit(n1→E)` ahead of Alice's re-included commit;
  - it reveals n1 to E.
- The registry is now E's. §13.1.3's "whoever learns rk_d … can only commit later" is false within the reorg depth.
- The recovery-era minimum of 112 is above 99, and that configuration is clean.
- Fix: `EXIT_REVEAL_MIN ≥ 100` (reorg depth + 1) at all times. That makes it equal in effect to the recovery-era value, so one constant of 112 could serve both eras.

**X-1. A wrong-tag twin blocks the honest commit, causing lock-out.**
- Trace: the adversary copies Alice's `xc` from the mempool with a garbage tag and mines it first. "If xc is already pending, the message has no effect", so Alice's commit is never recorded and her later reveal fails X2.
- She can retry only with another payout script, which X6 forbids once the address has a registry entry, or after the twin expires, and the adversary can repeat the copy each time for 65 bytes.
- Fix: the pending set is keyed by `(xc, t)`, and a reveal looks for a commit with matching `xc` and the correct tag. The wrong-tag copy then becomes an inert separate commit.

**X-2. X8's hold is global, so commit spam delays every exit.**
- Trace: a junk commit at an earlier position holds Alice's claims, although it cannot relate to her note.
- Any commit by anyone holds every later claim until it is revealed or expires: up to 2 × 40,320 blocks with one refresh, at a cost of 98 bytes, and routinely about 40,320 blocks from ordinary traffic.
- Fix: release a held claim when no pending commit **with the same tag** is earlier. Only a holder of `rk_d` can produce a commit carrying the tag, and a competing reveal for the note must carry that tag (X2), so no protection is lost.

**X-3. Anyone can use up a commit's one refresh.**
- The refresh message is `0x00 || xc` with no authentication. Trace: the adversary refreshes Alice's commit right after it is mined, and her window ends near `g + 40,320` instead of the `2 × 40,320` she could have had.
- This shortens the time a censor must outlast.
- Fix: a refresh is valid only in the last `EXIT_REFRESH_LEAD` blocks before expiry (for example 1,152). An early griefing refresh then costs the owner at most that lead.

All three fixes together, `exit/spec fixed`, check clean in both checkers (487,113 and 31,855 states).

Not modelled for the specification: frozen-mode reveals (X4), the anchor and path checks (X5, which assume an ideal hash), and the recovery-branch guard C11 with its registry tree (SPEC-28's purpose). Note also that one address's commits are linkable to each other through `t` (privacy only; see the analysis document).

## The review's findings in these models

| Review | Plan as written | Accepted fix | What the fix broke |
|---|---|---|---|
| R-1 | counterexample | dummy domain: clean | nothing found |
| R-2 | counterexample | withdrawal of at least V_c: clean | C-1 |
| R-3 | counterexample | registry, as in SPEC-29 | E-8 (closed by SPEC-29), X-1 |
| R-4 | counterexample | seniority buckets | E-6, E-7 |
| R-8 | counterexample | pause: clean | P-1 |
| R-9 | counterexample | propagation: clean | nothing found |
| R-13 | counterexample | rollback | E-6 |
| R-14 | counterexample | transparent and exempt: clean | nothing found |
| R-16 | counterexample | FIFO queue | Q-1 |
| R-20 | specification gap only | window and hold | E-3 (still in SPEC-30), X-2, X-3 |
| R-34 | unbounded under the "repeat" reading | cap at 2×: clean | nothing found |

## Modelled versus assumed

**Modelled:**
- pool balance, nullifier set, note tree;
- block connect and disconnect with reorgs;
- skip rule, fees and host attribution;
- forgery, freeze triggers, voiding, the pause and its clock;
- gross and net caps, the immediate budget, the queue;
- vault funding and YED;
- the commit–reveal exit as plan, review and specification each define it, against payer, observer, censor, reorg and spam adversaries;
- the frozen-mode payout rules, the canaries, nullifier injection;
- the ratchet as a function.

**Assumed:**
- proof soundness when not broken;
- an ideal Keccak;
- that the merge circuit binds inner host lists;
- mempool policy and governance;
- the Yellowback claim rules beyond "a claim spends the vault output";
- X4, X5 and C11.

**Bounds:** horizons of 4 to 25 blocks, reorg depth 2 or 3, two or three notes, amounts up to 6.

## Findings against yugen-spec version 0.3 (head `8d298f0`)

New models, each in both checkers (Python `models/<name>.py`, TLA+ `tla/<Name>.tla`; `make check` runs both and compares). Every specification configuration reproduces its finding in both checkers; every fixed configuration is clean in both, with equal distinct-state counts.

| Model | Configuration | Python states | TLC states | Verdict |
|---|---|---:|---:|---|
| Bundle | spec, queued withdrawal debited twice (B-1) | 53 | 53 | both: Conservation, PoolBacksNotesAndClaims |
| Bundle | spec, voiding moves no value (B-2) | 62 | 62 | both: Conservation, PoolBacksNotesAndClaims |
| Bundle | spec, G and I of a leaf withdrawal not in the undo record (B-3) | 12 | 12 | both: ReorgRestoresExactState |
| Bundle | spec, withdrawal above K (B-4) | 4 | 4 | both: QueueEntryServable |
| Bundle | fixed: all kinds, front-running, races, freeze, reorg depth 1 | 38,639 | 38,639 | both clean |
| Bundle | fixed: queue, service, voiding, reorgs | 164 | 164 | both clean |
| Bundle | fixed: S3, two host records, front-running, reorgs | 36,851 | 36,851 | both clean |
| Outflow | spec, released exit claims bypass the cap (O-1) | 42 | 9 | both: ExtractionWithinPerWindowBound |
| Outflow | fixed, bound with one K under a rising cap (O-2) | 3,268 | 3,268 | both: ExtractionWithinBoundAtBreakWindowK |
| Outflow | fixed: exits as withdrawals, rising cap, queue, freeze | 13,733 | 13,733 | both clean |
| Canaries | spec, A and B claims only pause (K-1) | 5,458 | 1,716 | both: NoForgeryOnceCanariesShowIt |
| Canaries | fixed: the second single-system claim freezes | 4,598 | 4,598 | both clean |
| ExitHold | spec, public tag holds a later claim (X-4) | 12,086 | 12,086 | both: HonestN2PaidBeforeLateWindowEnds |
| ExitHold | sanity: reveal minimum below the anchor window | 14,136 | 27 | both: FormerPayerCannotTakeN2 (and the lock-out) |
| ExitHold | fixed: hold only by commits earlier than the registry entry | 11,620 | 11,620 | both clean |
| ExitSpec | X-4 fix against every earlier exit adversary (TLC bounds) | 31,855 | 31,855 | both clean |
| ExitSpec | X-4 fix against every earlier exit adversary (Python bounds) | 487,113 | — | clean |
| Weight | spec (W-1, W-2) | 8 | 8 | both: LeafStillFits, RecursionClaimIncludable |
| Weight | fixed | 10 | 10 | both clean |
| Incentive | spec, steal then fire (I-1) | 64 | 24 | both: FiringAtOnceIsBest |
| Incentive | fix with an undersized bounty | 62 | 24 | both: FiringAtOnceIsBest |
| Incentive | fixed | 64 | 64 | both clean |

Where a violating configuration has fewer TLC states than Python states, TLC stopped at its first violation; the violated sets agree. The scaled parameters of each model are in its docstring and its `.cfg` files.

### B-1. A queued withdrawal is debited from the pool twice

- §15.6 B6: a queued withdrawal "is applied", and an applied transfer changes `B` by `vb_in − vb_out − fee`. §13.3.2: "a released exit claim or a served queue entry debits its amount". Read together, a queued withdrawal is debited at application and again when served.
- Trace (`bundle/spec … (B-1)`, K = 2, note of 5, fee 1): withdraw 2 (matures, G = 2); withdraw 1 (G + 1 > K, queued; B already debited); next window, the entry is served and B is debited again. Transparent value plus `B` falls below the issued amount; `B` no longer backs the unspent notes.
- Fix: §13.3.2 reads "An applied leaf or bundled transfer changes it by `vb_in − vb_out − fee`, a queued withdrawal included; serving a queue entry changes `G` and starts the output's maturity and does not change `B`; a released exit claim debits its amount." Checked clean in `bundle/fixed …` (all three configurations).

### B-2. Voided outputs become claims on a pool that does not hold them

- §13.3.8 voids every unmatured output and queue entry and makes each a frozen-mode claim of its amount; §13.3.9 pays claims from `B_f`, "the pool balance at the freeze". The amounts were debited from `B` when the withdrawal (or fee) was applied, and §13.3.2 says nothing else changes `B`. So `B_f` does not hold the voided amounts, and every voided claim is paid out of the honest notes' value, with no forgery at all.
- Trace (`bundle/spec … (B-2)`): withdraw 2 from a note of 3 (matures; B = 0 after the fee); freeze: the output (2) and the unmatured fee outputs (1) are voided; claims 3 against `B = 0`.
- Fix: at frozen-mode entry `B` is credited with the amount of every output and queue entry it voids (fee income outputs and host outputs included), and the undo data records the credit (§13.3.2 lists it with the frozen-mode state changes). §13.3.2's "nothing else changes it" gains "except voiding at frozen-mode entry, which credits the voided amounts". Checked clean in `bundle/fixed …`; it is also what the earlier settlement models assumed (`exit/frozen`: "value back in pool").

### B-3. The window totals of a leaf withdrawal are in no undo record

- §13.3.2 records `G` and `I` "before it" for a bundle only; the block record lists `B` and the exit, queue, pause, halt, bounty-claim and frozen-mode changes, not `G` or `I`. A leaf withdrawal and queue service change `G` and `I` too.
- Trace (`bundle/spec … (B-3)`): a leaf withdrawal mid-window (G = 2), disconnect: `G` stays 2, while a replay of the chain has `G = 0`; the next block classifies withdrawals against a gross outflow that never happened.
- Fix: every block's undo record holds `G`, `I` (and so the window index) as they were before the block; disconnect restores them. Checked clean with reorgs in `bundle/fixed …`.

### B-4. A withdrawal above `K` is queued for good and blocks the queue

- §13.3.5 queues a withdrawal when `G + a > K` and serves the head "while the head fits `G + a ≤ K`". A withdrawal with `a > K` never fits: it is never served, and since service is in queue order every later queue entry waits behind it until the value cap has grown enough for `K ≥ a`, which never happens if `a > RATCHET_CMAX × OUTFLOW_CAP_PERMILLE / 1000`. At activation `K` is 2,625 YEC: one withdrawal of 2,626 YEC blocks the queue for at least a ratchet period (103,680 blocks); anyone with that much YEC can do it on purpose, locking every queued honest withdrawal.
- Fix: a withdrawal (leaf or bundled, and the released exit claim of O-1's fix) with `vb_out > K` of its window is invalid; in a bundle it is a failure, not a skip (`K` never falls while the pool is not frozen, so a host checks it once). Wallets split larger withdrawals. Checked: `QueueEntryServable` clean in `bundle/fixed …`.

### O-1. Released exit claims are paid outside the cap and maturity

- §13.1.3 X8: a released claim's "payout then becomes final under the pool's exit rules". §13.3.5 counts every released exit claim to `G`, but classifies (queue, immediate, maturing) only "a withdrawal". Read as written, a released claim is paid at release, whatever `G` is. A forger who has broken both systems knows the openings of its forged notes and exits them by hash alone, `EXIT_REVEAL_MIN` blocks after committing, with no limit per window: the S-5 extraction bound fails.
- Trace (`outflow/spec … (O-1)`): break; two forged exits of 2 released in one block with K = 2: extracted 4 > bound 1.
- Fix: a released exit claim (normal mode) is a withdrawal of its value at its release height for §13.3.5: queued if `G + v > K`, immediate if `v ≤ τ` and `I + v ≤ Ks`, otherwise maturing; its output is voided at a freeze and becomes a claim in its bucket (B-2 credits it back). X8 text: "Its payout is then a withdrawal of `v` under §13.3.5." Checked clean in `outflow/fixed` with the per-window bound below.

### O-2. The extraction bound must be summed per window

- Since SPEC-83, `K` and `Ks` are read per window from `cap(h_w)`. §13.3.5 still states the bound with one `K` and `Ks`. With the break window's values the bound is violated under a rising cap (trace `outflow/fixed, the bound … (O-2)`: the break in a window with Ks = 1, then two immediate withdrawals in the next window, where Ks = 2).
- Fix (text): extraction ≤ `Σ_{w ∈ W(a,E)} Ks(w) + Σ_{w ∈ W(a,E_m)} (K(w) − Ks(w)) + φ·max(0, E_m − a)`, with `W(x, y)` the windows touched by `[x, y)` and `K(w)`, `Ks(w)` read at each window's first height. Checked clean (`ExtractionWithinPerWindowBound`) with exits, the queue and a freeze.
- Window-start timing cannot be gamed: `K` depends on the height alone (and stops at a freeze), not on `B`, so deposits placed around a window start change neither `K` nor `Ks`. The models include deposits and found nothing. (Maturity doubling does read `B`: deposits can keep it from doubling, which only shortens maturity back to `M`; the bound already uses `M`.)

### K-1. Both single-system canaries fired only pause the pool

- §13.2.1: a system A (B) claim starts a canary pause and records the system as broken; nothing changes when the other system's claim has already been accepted. An accepted A claim and an accepted B claim together prove both leaf systems broken, which is exactly what lets a forger apply false transfers; the pool pauses for `PAUSE_BLOCKS` and, unless miners renew or a release comes, runs on with both systems known broken.
- Trace (`canaries/spec …`): capability {leafA, leafB}; claim A (pause), claim B (pause extended), the pause ends, a forged leaf transfer is applied. The forger collects both system bounties (`2 × RATCHET_C0/40`, the same as the root output) and keeps the pool open, so it never has a reason to fire the canary root.
- Fix: an accepted single-system claim while the other system's claim stands (not cleared by a release) puts the pool in frozen mode at that transaction, as the canary root does (`Z` as for a canary; bounty share `BOUNTY_FREEZE_PERMILLE`). Checked clean. The mixed pairs (A with RB, RA with B, RA with RB) need no rule: the bundle-only halt already stops the only forgery they enable (bundles), and leaf transfers still rest on one sound leaf system.
- Also checked, clean in both rule sets: no claim is accepted without the break it stands for (`NoCanaryWithoutItsBreak`: dummies, replays, the other system's slot and the other mode are refused by the rules listed in `models/canaries.py`); recorded bounty claims are paid only in a frozen-mode settlement; a pause never locks the pool (Python AG EF goal).

### X-4. A public tag lets anyone hold a later claim of the address (lock-out in frozen mode)

- X8 (SPEC-56) holds a claim while a pending commit with the claim's tag is earlier than the claim's commit, on the ground that "only a holder of `rk_d` can produce a commit under the address's tag". After the address's first accepted reveal, `rk_d` and `nkc` are public, so the tag is public: anyone can commit under it.
- Trace (`exithold/spec …`, frozen, late window ends at 8): Alice exits n1 (reveal at 3, tag public); Mallory mines a junk commit under the tag at (3,0); Alice commits n2 at (3,1) and reveals at 5; her claim is held by the junk commit, which Mallory refreshes in its lead window; it is still held when the late window ends, so n2 is never paid. In normal mode the same costs Alice a delay of up to `2 × EXIT_REVEAL_MAX` per junk commit, renewable, for two `EXIT_COMMIT_FEE`s. It affects every note of an address committed after the address's first reveal (a note kept back, or received later), which wallet rule "commit every note before the first reveal" does not prevent.
- Fix: once the address has a registry entry at position `e`, a claim is held only by a pending same-tag commit earlier than both the claim's commit and `e`. A reveal that could take the payout must have a commit earlier than `e` (X6), and nobody but the owner could commit before `e`, so nothing is lost. Checked clean in `exithold/fixed` and against every earlier adversary of the specification model (`exit/spec fixed with the registry-limited hold`, 487,113 and 31,855 states).

### W-1. Bundles can take the leaf transfer's byte room

- W4 and W5 reserve weight, but W2 (block bytes) is shared. Proofs count to weight, not to block bytes, so bundles within W5 can fill block bytes: at the specification's values, bundles of 1,990,000 bytes with 800,000 proof bytes satisfy W5 (2,790,000 ≤ 2,850,000), and a leaf transfer of 17,456 bytes (the reserve's own breakdown, proofs excluded) then breaks W2. This is not ordinary censorship: it needs no choice to exclude anyone, only bundles that pay more per byte.
- Fix: W5 also bounds the bundle transactions' bytes: together at most `BLOCK_BYTES_MAX − LEAF_BYTES_RESERVE`, with `LEAF_BYTES_RESERVE` the largest leaf transfer transaction's bytes (17,456 by the reserve's breakdown). Checked clean (`LeafStillFits`).

### W-2. A recursion canary claim may not fit W4

- W4 bounds "every leaf transfer transaction (canary claims included)" by `LEAF_RESERVE` (1,150,000). A recursion claim carries a sub-bundle proof, bounded only by `PROOF_BYTES_MAX` (1,835,008). If one system's one-leaf sub-bundle proof is larger than about 1,149,000 bytes, its recursion canary can never be claimed.
- Fix: a recursion canary claim counts with the bundle transactions under W5 (and W1), not under W4; or the specification bounds a one-leaf sub-bundle proof by `LEAF_RESERVE` minus the claim's bytes and both systems test it. The model checks the first. A miner who includes a claim makes room for it by leaving out bundles, which the bounty pays for.

### I-1. R-15: the bounty does not make firing at once the best strategy

- **The text's relation fails at any cap.** "30 windows of the immediate budget stay below the bounty" needs `30 × Ks ≤ E`, that is `30 × cap × OUTFLOW_CAP_PERMILLE × OUTFLOW_IMMEDIATE_PERMILLE / 10^6 ≤ max(BOUNTY_MIN, B × BOUNTY_FREEZE_PERMILLE / 1000)`. With `B ≤ cap`: `30 × 125 × 250 / 10^6 = 0.9375 > 0.1`. Even the immediate budget alone is covered for only `1000 × BOUNTY_FREEZE_PERMILLE / (OUTFLOW_CAP_PERMILLE × OUTFLOW_IMMEDIATE_PERMILLE / 1000) = 3.2` windows, and only with a full pool.
- **Steal, then fire.** The part paid at once (`now`, at most the bounty output) is never netted; only the deferred part is, and it is paid from what is left after every claim. A forger who steals for one window and then fires gets the stolen value plus `now`, which beats firing at once whenever the theft exceeds the unclaimed surplus. Trace (`incentive/spec …`): fire at once pays 8; steal one window (5 at once, 15 maturing) and fire pays 28.
- **The relation** (quiet theft over `N` windows before someone else freezes the pool; `m = ceil(EXIT_MATURITY / OUTFLOW_WINDOW)`, `K_j`, `Ks_j` per window as in O-2, fee income `φ`):

  `Q(N) = Σ_{j<N} Ks_j + Σ_{j<N−m} (K_j − Ks_j) + φ × max(0, N × OUTFLOW_WINDOW − EXIT_MATURITY)`

  Firing at once beats a quiet theft that lasts `N` windows only if the guaranteed bounty `O ≥ Q(N)`. At a constant cap `c` (`m = 1`): `O ≥ c × OUTFLOW_CAP_PERMILLE × (N × OUTFLOW_IMMEDIATE_PERMILLE + (N − 1) × (1000 − OUTFLOW_IMMEDIATE_PERMILLE)) / 10^6 = c × 125 × (1000N − 750) / 10^6`. With `O = CANARY_ROOT_BOUNTY = RATCHET_C0 / 20` and `c = RATCHET_C0` this holds for `N = 1` only (`Q(2) = 0.156 C0 > 0.05 C0`; `Q(30) = 3.66 C0`), and for no `N` once `cap > 1.6 × RATCHET_C0`, since the outputs are fixed amounts and the cap grows to `64 × RATCHET_C0`. Under spec 0.3 only `O` is guaranteed: the deferred part is paid from unclaimed value, which is 0 when every holder claims.
- **Fix (checked):** pay the whole bounty in the settlement, from a bounty output outside the pool of value `Ob`, net of `λ` times the over-claim with `λ > 1` (finder's payoff `T + max(0, Ob − λT)`), and size `Ob ≥ Q(N_d)` at the largest cap the release allows (`RATCHET_CMAX` or the cap at the next release), where `N_d` is the detection horizon the design relies on; a release that raises `RATCHET_CMAX` raises `Ob` with it. With `λ = 2` stealing first never pays more than `Ob`, and quiet theft up to `N_d` windows pays at most `Q(N_d) ≤ Ob`. `incentive/fixed` (`Ob = Q(3)`) is clean; `Ob < Q(N)` gives the counterexample (`incentive/fix with an undersized bounty`). The cost is that the finder waits for the late window's end. At `N_d = 30` and the cap at `RATCHET_C0` this needs `Ob ≥ 3.66 × RATCHET_C0`, more than the pool can hold, so the lead architect chooses between a short detection horizon backed by monitoring (`N_d = 1` needs only the present output) and smaller `OUTFLOW_CAP_PERMILLE` / `OUTFLOW_IMMEDIATE_PERMILLE`: `Q(N)` is linear in both.

### Checked clean in spec 0.3 (no finding)

- Skip rules S1 to S3 with value balances: a skipped deposit spends no input, a skipped withdrawal creates no output (`SkippedTransferMovesNoValue`); the owner front-running her own deposit's input (S2), the same deposit or withdrawal in two bundles or twice in one bundle (S1), deposits over the value cap (S3); B7. Conservation of transparent plus pool value under the fixes.
- Undo by the applied set (B9) across reorgs, including queue service and frozen-mode entry, once B-3 is fixed (`ReorgRestoresExactState`).
- Host fees by record: payouts per record from applied transfers only, never above applied fees, two records per bundle (`HostPaidOnlyForAppliedFees`).
- Outputs of a bundle are voided at a freeze as a leaf transfer's are, and become backed claims (with B-2).
- The recovery-branch guard (C11 with the permanent registry, SPEC-28, SPEC-60, SPEC-63): a former payer who knows a later note's opening cannot take it through mode 1 or through an exit, with the mode switching to 1 at any height (`FormerPayerCannotTakeN2`); the guard rests on `EXIT_REVEAL_MIN ≥ ANCHOR_WINDOW + 16` (scaled `R ≥ AW`; with `R < AW` the model finds the theft). Once an address has a reveal, its later notes can only exit in mode 1, by design (§13.1.1).

### Modelled versus assumed (0.3 additions)

**Modelled:** the bundle skip rule, deposits with transparent inputs, outflow classification in list order, queue service, voiding, host records, undo; K and Ks per window from a rising cap; released exit claims; the five canaries with pause, halt, freeze and bounty claims against every capability subset; the per-tag hold with a public tag, the late window, the recovery branch and mode switch; W1 to W5; the forger's choice between theft and firing.

**Assumed:** proof soundness of each unbroken layer; that a bundle circuit enforces PC-2 (BC-1); that the transfer hash binds a transfer's outputs (so hosts cannot redirect); script verification of deposit inputs (S2's "unspent" is modelled, signatures are not); deposit-signature digests (§15.5); miner policy; X5; the anchor table (B2) and statement digests (B3, B4); host indexes (§17). Canary acceptance is encoded as a predicate per capability, not by proof objects.

**Bounds:** horizons of 1 to 10 blocks, reorg depth 1, one or two transfers per bundle, two host records, amounts up to 9; the windows, maturity and caps scaled as each model states.

## Findings against yugen-spec versions 0.3.1 and 0.3.2 (head `01058da`)

New models: `funded` (SPEC-107 and the settlement), `horizon` (the bounty incentive over several windows), `tree` (SPEC-109), `separation` (SPEC-110). Extended: `bundle`, `outflow`, `exithold` (0.3.1 as written). Each in both checkers; `make check` runs both and compares. Every finding below is **Original (the Ycash developers, 2026)**: found by these models; no paper was used (the models rest on the specification alone). Sources checked for prior statements: yugen-spec 0.3.2 and its decisions log, the earlier findings in this file.

| Model | Configuration | Python states | TLC states | Verdict |
|---|---|---:|---:|---|
| Bundle | 0.3.1: all kinds, front-running, races, freeze, reorgs | 38,639 | 38,639 | both clean |
| Bundle | 0.3.1: withdrawals above K beside skipped transfers (SPEC-99 placement) | 15,777 | 15,777 | both clean |
| Bundle | 0.3.1: queue, service, voiding | 164 | 164 | both clean |
| Bundle | 0.3.1: tight cap, host records, reserve share (SPEC-106) | 36,851 | 36,851 | both clean |
| Outflow | 0.3.1 without X1's cap: a released claim above K queued | 12 | 12 | both: QueueEntryServable |
| Outflow | 0.3.1: X1 cap, exits as withdrawals, rising cap, queue, freeze | 73,448 | 73,448 | both clean |
| ExitHold | 0.3.1: SPEC-103 position rule, n2 committed before or after n1 | 13,944 | 13,944 | both clean |
| Funded | 0.3: funded-note spend withdraws the pool (SPEC-107 as found) | 8,967 | 8,967 | both: FiringDebitsAtMostBAC, PreFreezeExtractionWithinBound, FiringAloneCostsAliceNothing |
| Funded | 0.3.1, canary value outside `B` as Theorem V′ states (K-2) | 57,427 | 57,427 | both: FiringAloneCostsAliceNothing |
| Funded | 0.3.1, the bound's `E` the freeze height as §13.3.5 writes it (O-3) | 62,275 | 62,275 | both: PreFreezeExtractionWithinBound |
| Funded | 0.3.1 with the K-2 and O-3 fixes: capability none, A, B, both; pause, release, settlement | 499,325 | 499,325 | both clean |
| Horizon | 0.3.1 netting, cap `C0`, two windows (I-1 beyond one window) | 237 | 179 | both: FiringAtOnceIsBest |
| Horizon | 0.3.1 netting, cap `C0`, one window | 35 | 35 | both clean |
| Horizon | 0.3.1 netting, cap `2 C0`, one window (I-2) | 35 | 14 | both: FiringAtOnceIsBest |
| Horizon | I-2 fix, cap `2 C0`, one window | 35 | 35 | both clean |
| Horizon | I-2 fix, unclaimed honest value `L = 5` | 38 | 33 | both: FiringAtOnceIsBest |
| Horizon | I-2 fix, pool 20 % full, no floor (I-3) | 33 | 29 | both: FiringAtOnceIsBest |
| Horizon | calibrated point (kp 20, sf 150, 6 windows of 2 blocks, `M` = 2 windows) | 290,602 | 290,602 | both clean |
| Horizon | grid sweep against the closed-form region | 1,728 points | 288 points | model = closed form at every point; TLC = Python at every sampled point |
| Tree | 0.3.1 (no proof bound), 0.3.2, 0.3.2 with the bound too low | 75,897 each | 75,897 each | as expected (below) |
| Separation | padding lemma, two blocks; registry content 0.3.2; a fixed entry of 304 | 166,464; 95,352; 95,367 | 166,464; 95,352; — | clean; clean; both: NoCoincidenceThroughChosenBytes |

Python counts state for state with TLC wherever both are clean; where a configuration violates a property TLC stops at the first violation, and the violated sets agree.

### 0.3.1: each fix against the adversary that found it

| Finding | 0.3.1 rule | Model and configuration | Result |
|---|---|---|---|
| B-1 | SPEC-96 | `bundle/spec 0.3.1 …` (all four) | clean; B-1's adversary (queue service) in every one |
| B-2 | SPEC-97 | same, with freezes | clean (`PoolBacksNotesAndClaims`) |
| B-3 | SPEC-98 | same, reorg depth 1, leaf withdrawals | clean (`ReorgRestoresExactState`) |
| B-4 | SPEC-99 (check before the skip rules) | `bundle/spec 0.3.1: withdrawals above K beside skipped transfers` | clean; the placement before S1 refuses strictly more bundles than the model's fix (15,777 against 29,621 states) and opens no path |
| B-4 for exits | SPEC-99, X1 (`v > K` invalid in normal mode) | `outflow/spec 0.3.1 …` | clean; without the cap the released claim queues unservably (12 states) |
| O-1, O-2 | SPEC-100, SPEC-101 | `outflow/spec 0.3.1 …`, `funded/…` | clean against the per-window bound, but see O-3 |
| K-1 | SPEC-102 | `canaries/fixed` (rule identical to the text), `funded/…` | clean |
| X-4 | SPEC-103 with the position rule | `exithold/spec 0.3.1 …` and the earlier `exit/spec fixed with the registry-limited hold` | clean |
| W-1, W-2 | SPEC-104 | `weight/fixed` (rule identical to the text) | clean |
| I-1 | SPEC-105, SPEC-106 | `horizon/…`, `funded/…` | one window clean at cap `C0`; I-2, I-3 below |
| SPEC-106 | reserve and keep-back | `bundle/spec 0.3.1 …` (share of fees, conservation, never voided), `funded/…` (`ReserveKeepsBackUnfiredClaims`) | clean |

### K-2. The pool balance at activation is not specified, and Theorem V′ excludes the canary's value

**Provenance:** Original (the Ycash developers, 2026), `models/funded.py`.

- Rule at fault: §13.3.2 never states `B` at activation; `statement-theorem.md` Theorem V′ states `Σ S_h = B_h + CANARY_VALUE − (exits accepted but not yet paid)`, so `B` does not hold the funded note's value (its proof sketch says "`B = 0` plus the canary's funding", which reads the other way). SPEC-107 pays the finder's exempt withdrawal "from the pool" and leaves "the rest of the note's value … in the transfer's output notes, … claimed in the settlement like any note".
- Under Theorem V′'s reading both are paid by the honest holders. Trace (`funded/spec 0.3.1, canary value outside B …`, `B` = 6 of Alice's value, `CANARY_VALUE` 4, `BOUNTY_AT_CLAIM` 1): the forger spends the funded note and nothing else (no forged value): `B` = 5, frozen; settlement (cut-off `Z` = −1, so Alice's notes and the output note share the junior bucket): Alice claims 6, the forger claims its output note of 3, the bucket is paid 5 pro rata; Alice loses 3 (1 if the forger does not claim it). Firing the funded canary, the act the bounty exists to reward, costs the honest holders up to `CANARY_VALUE`.
- Fix (specification text): §13.3.2, first bullet list, add "At activation `B = CANARY_VALUE`: the activation block deposits the funded canary note's value from the activation parameters' funding, as it creates the canary-root bounty output and the canary reserve." Theorem V′: "`Σ S_h = B_h − (value of exits accepted but not yet released)`". §13.3.4, conservation: "transparent value plus `B` plus `Rc` plus the unspent bounty outputs" is then exact from activation. Checked clean in `funded/spec 0.3.1 + K-2 fix …` (`FiringAloneCostsAliceNothing`, `AliceLossWithinTheftAndSeniority`).

### O-3. The extraction bound misses the block of the freezing transaction

**Provenance:** Original (the Ycash developers, 2026), `models/funded.py`.

- Rule at fault: §13.3.5's bound sums `Ks` over the windows touched by `[a, E)` and `K − Ks` over `[a, E_m)`, `E` "a freeze at `E`", `E'` "the last creation height whose maturity ends before `E`". Frozen mode takes effect at the freezing transaction (S-1), so the transactions before it in block `E` stand, and an output whose maturity ends at `E` is spent in block `E` before the freeze.
- Trace (`funded/spec 0.3.1, the bound's E is the freeze height (O-3)`): break at 0; in block 0 the forger withdraws 1 at once, then spends the funded note (frozen at 0). Extracted 2 (1 + the exempt `BOUNTY_AT_CLAIM`); the bound as written is 0 + 1. When the freezing block is the first of a window, a whole `Ks` is missed.
- Fix (text): "Between a break of both proof systems at height `a` and a freeze by a transaction of the block at height `E`, a forger extracts at most `Σ_{w ∈ W(a, E+1)} Ks(w) + Σ_{w ∈ W(a, E_m)} (K(w) − Ks(w)) + φ·max(0, E_m − a) + BOUNTY_AT_CLAIM·[the funded note fired]`, `E_m = min(E + 1, E'' + 1)` with `E''` the last creation height whose maturity ends at or before `E`." The last term is SPEC-107's exempt withdrawal, which the bound also omits. Checked clean in `funded/spec 0.3.1 + K-2 fix …`.

### SPEC-107: what the model proves

At the bounds (cap 16, `K` = 4, `Ks` = 1 per window of 2 blocks, `M` = 2, `CANARY_VALUE` 4, `BOUNTY_AT_CLAIM` 1, reserve 4, root output 2, `λ` = 2, horizon 4 blocks, up to 2 transactions per block; withdrawals that would queue are left to the Outflow model), with every capability (none, A, B, both), pauses by signal and by canary, releases, other freezes and every settlement choice (Alice claims all or leaves her deposit unclaimed; the adversary claims all or nothing):

- the funded-note spend debits the pool by exactly `BOUNTY_AT_CLAIM` (`FiringDebitsAtMostBAC`); conservation of transparent value + `B` + `Rc` + the root output, and `B ≥ 0`, hold through every firing;
- **an adversary who broke one system only** (A, or B) takes nothing from the pool and costs Alice nothing (`SingleSystemTakesNothingFromThePool`); its total is its canary bounties, at most `E_sys` per fired canary (attained: 4 = 2 × 2, the system and recursion canaries of that system), paid from the reserve;
- **an adversary who broke both** extracts before the freeze at most `Ks·|W(0, E+1)| + (K − Ks)·|W(0, E_m)| + BOUNTY_AT_CLAIM` (O-3's form; attained, 6 at horizon 4); its bounty is at most the sum of the entitlements of the canaries it fired; Alice's loss is at most what was extracted plus the face value of her claims junior to the adversary's first claim plus the floors of the pro-rata bucket (`AliceLossWithinTheftAndSeniority`): the E-7 seniority residual, nothing more;
- under 0.3 the same model withdraws the whole pool in the freezing transaction (SPEC-107 as found).

### I-2. The bounty is netted before it is capped by its sources

**Provenance:** Original (the Ycash developers, 2026), `models/horizon.py`.

- Rule at fault: §13.3.9 pays `min(max(0, Bc − λ·O), A)`. When the sources `A` (root output rest, reserve free part, remainder `R`) hold less than the deferred entitlement `Bc`, a theft `T` with `λT ≤ Bc − A` is netted to nothing and the finder keeps it: `P(T) = T + now + A > P(0)`. §13.3.4's inequality assumes "the sources hold `E − now`"; with `E` a share of the pool and the sources fixed amounts plus a fee share, they stop holding it once `BOUNTY_FREEZE_PERMILLE × B / 1000 − BOUNTY_AT_CLAIM > CANARY_ROOT_BOUNTY − BOUNTY_AT_CLAIM + free(Rc) + R`, that is from a full pool of about `1.5 × RATCHET_C0` (half a ratchet period after activation) unless fees have grown the reserve.
- Trace (`horizon/spec 0.3.1 at cap 2 C0 …`, units of `RATCHET_C0 / 1000`): fire at once pays 1 + min(199, 145) = 146; withdraw 1 at once, then fire: 1 + 1 + min(max(0, 198 − 2), 145) = 147.
- Fix (text, §13.3.9): "the amount `max(0, min(Bc, A) − BOUNTY_NET_LAMBDA × O)`" (cap first, then net). Then `P(T) ≤ T + now + max(0, D − λT)` with `D = min(E − now, A)`, which is below `P(0) = now + D` for every `0 < T ≤ D` when `λ ≥ 2`. Checked clean (`horizon/I-2 fix …`); §13.3.4's inequality then holds with `D` in place of `E − now`.

### I-3. The incentive region (SQ-47): firing at once dominates only within these inequalities

**Provenance:** Original (the Ycash developers, 2026), `models/horizon.py` (closed form `region()`, checked against the model at every grid point).

Notation: `c` the value cap, `B` the pool when the forger could fire, `κ = OUTFLOW_CAP_PERMILLE/1000`, `ι = OUTFLOW_IMMEDIATE_PERMILLE/1000`, `σ = BOUNTY_FREEZE_PERMILLE/1000`, `n = BOUNTY_AT_CLAIM`, `E = max(BOUNTY_MIN, σB)`, `A = (CANARY_ROOT_BOUNTY − n) + free(Rc)`, `m = ceil(EXIT_MATURITY / OUTFLOW_WINDOW)`, `N` the outflow windows the detection horizon touches, `L` the honest value never claimed. The most a forger has spent by the end of the horizon is

`Q(N) = min(B, κc·(N·ι + max(0, N − m)·(1 − ι)))`

and firing at once is the best strategy over every horizon up to `N` windows iff, with `D = min(E − n, A + L)`:

- (R1) `Q(N) ≤ D`;
- (R2) `L = 0` or `E − n ≥ A + L` (unclaimed honest value hides theft from `O` unless the sources already bind);
- (R3) `λ ≥ 1` (`λ > 1` for strict dominance; the specification's `λ ≥ 2` is inside), or `Q(N) ≤ L` with the sources binding;
- (R4) with the 0.3.1 netting only: `E − n ≤ A + L` or `Q(N) ≤ L` (I-2).

Outside the region the model gives the counterexamples: two windows at spec values (`horizon/spec 0.3.1 at cap C0: two windows …`: 125 spent after one window's maturing withdrawal against 100 for firing at once; `Q(2) = 0.156 c > 0.1 c`); I-2 above; `L = 5` (`horizon/I-2 fix …, L = 5`: withdraw 2, fire, 101 against 100); and the pool fraction (`horizon/… pool 20 % full …`): `E` is a share of the pool but `Q` a share of the cap, so with the pool below `κι/σ` of the cap (31 % at spec values) one window's immediate budget beats the share and only `BOUNTY_MIN` protects. No region dominates quiet theft for every horizon: `Q(N)` grows with `N` up to `B` while `E ≤ σB < B`.

Calibration inequalities (step 1.7), for a detection horizon of `N` windows and every cap `c` a release allows (`m = 1` at spec values):

1. `κ·(N·ι + (N − m)(1 − ι))·c ≤ min(max(BOUNTY_MIN, σB) − n, A)` for every pool `B` from `B_min` to `c` that the design must cover. At spec values (`κ = 0.125`, `ι = 0.25`, `σ = 0.1`) this holds for `N = 1` only, for `B ≥ 0.3125 c`, and for `c ≤ 4.8 RATCHET_C0` on the `A` side.
2. `A ≥ σc − n` at the largest cap (else I-2 without its fix, and with it the payoff is capped at `A`, so inequality 1 binds on `A`): the canary reserve must grow with the cap (for instance `CANARY_RESERVE_INIT` and the root output sized at `RATCHET_CMAX`, or the reserve share of fees calibrated to reach it).
3. `λ ≥ 2` (kept).
4. `L` is not consensus-measurable; the gain over firing at once is at most `L` (and zero while the sources bind).

Within these, the calibrated point `κ = 0.02`, `ι = 0.25`, `σ = 0.15`, sources `0.35 c`, six windows of two blocks with maturity two windows is checked clean (290,602 states in both checkers).

### SPEC-109: the proof count (no finding)

`tree` enumerates every tree the scaled shape limits allow (sub-bundles of 1 to 3 leaves, merges of 1 to 3, depth 2: 75,897 trees) with `TMAX` 7 and `MAXP` 14 (the analogue of 20,000: the most proofs within the total with sub-bundles of at least 2). In both checkers: the recurrence counts every proof (`ProofCountIsLeavesPlusNodes`); under 0.3.1 the node accepts trees above the certified count (step 0.6's reason for SPEC-109); under 0.3.2 every accepted tree is within it, every tree of sub-bundles of 2 or more is accepted, and trees of single-leaf sub-bundles near the total are refused, as §15.2 says; with the bound one lower, trees of large sub-bundles are refused (`BoundAdmitsSubBundlesOfS`). At the real limits (Python only): 69,905 by shape, 20,753 within 16,384 transfers, 18,705 with sub-bundles of 8, 18,569 under merges of 16, 16, 8, every count below `2^17` (BC-3) — each figure of §15.2 confirmed.

### SPEC-110: separation of every call (no finding)

`separation` treats each call as its padded Keccak[512] string with each input byte fixed, uncontrolled (nobody chooses it) or chosen, and two calls as coinciding iff no byte is fixed in both with different values. Checked: (a) the padding lemma of §3.3 for SHAKE256, SHA3-256 and Keccak-256 at every length up to 1,223 bytes (Python, three-position check) and up to 271 bytes with every position compared (both checkers), together with system A's raw transcript-start block (byte 135 zero); (b) every pair of calls of the same domain and length, from the §3.2 table parsed from the specification at `01058da`, variable entries at every length, the tree nodes, Falcon, ML-KEM, system A's Keccak-256 and its unframed leaf hash (both tags): the only coincidences are the 65 the specification states (13 variable ids each against ML-KEM `PRF_eta` and `J` and the two leaf hashes, each needing 12 fixed bytes on a value nobody chooses, and the documented Falcon hash-to-point one, SPEC-51). A fixed entry given the reserved length 304 coincides with the leaf hash through 4 bytes of the anchor root only, and is reported (the reason for the reservation).

### Not modelled (0.3.1 and 0.3.2)

The queue in the Funded and Horizon models (the Outflow model covers it); fee income `φ` (set to 0 in Funded and Horizon); the pausing canaries' deferred bounty being paid from the reserve as it grows block by block (paid once, by the release); several finders; a rising cap inside Funded and Horizon (Outflow covers it); honest withdrawals and exits in Funded; the circuits' enforcement of BC-2 to BC-5 (assumed: the tree model checks the recurrence and the node rule); the Keccak permutation itself (separation is argued on padded inputs; an equal output from different padded inputs is a collision).

## Findings against yugen-spec version 0.3.4 (head `c9e38a3`)

0.3.4 applied K-2, O-3, I-2 and I-3 (SPEC-127 to SPEC-130) and added SPEC-131 (the measured over-claim counts the unspent funded note), the widened Theorem V′ and 45 safety vectors. None of these was model-checked. New models: `ledger` (Theorem V′), `fees` (the extraction bound with fee income), `vectors` (the 0.3.4 safety vectors). Extended: `horizon` (the funded note's value in `B`, SPEC-131's term, the forger's own funded-note spend, a second grid), `funded` (SPEC-129 netting, SPEC-131's term, `OverClaimSeesTheft`). Each in both checkers; `make check` runs both and compares.

**Provenance.** Every result below is **Original (the Ycash developers, 2026)**, found or checked by the model named with it. Sources consulted before so labelling: yugen-spec 0.3.4 (`yugen-protocol.md` §13.3, `decisions.md` SPEC-127 to SPEC-132, `statement-theorem.md`, `CHANGELOG.md`), the earlier findings in this file, and the first page (title and abstract) of each of the 25 documents in the lead architect's reference collection; none of them treats pool turnstiles, outflow caps, frozen-mode settlement or bounty incentives, so no paper is cited. SPEC-131 itself is the specification author's (decisions.md, SPEC-131); what is ours is its check and the results I-4 to O-4.

| Model | Configuration | Python states | TLC states | Verdict |
|---|---|---:|---:|---|
| Horizon | 0.3.4 without SPEC-131's term, root only, cap `C0` full (YEC units) | 40 | 17 | both: FiringAtOnceIsBest (I-4) |
| Horizon | 0.3.4 with SPEC-131, root only, cap `C0` full, one window | 40 | 40 | both clean |
| Horizon | 0.3.4 without SPEC-131's term, the forger may spend the funded note | 45 | 45 | both clean |
| Horizon | 0.3.4 with SPEC-131, the forger may spend the funded note | 53 | 53 | both clean |
| Horizon | without SPEC-131's term, funded note available, `BOUNTY_MIN` binds | 5,392 | 2,163 | both: FiringAtOnceIsBest (I-4) |
| Horizon | with SPEC-131, funded note available, `BOUNTY_MIN` binds | 6,260 | 6,260 | both clean |
| Horizon | with SPEC-131, cap `6 C0` full, one window | 36 | 36 | both clean (I-5) |
| Horizon | with SPEC-131, cap `6.5 C0` full, one window | 36 | 32 | both: FiringAtOnceIsBest (I-5) |
| Horizon | 0.3.4 grid (canary value in `B`; with and without SPEC-131; with and without the funded-note option) against the closed form | 1,296 points, 1,635,113 states | 216 points | model = closed form at every point off the R2* margin (62 points where a one-unit margin is decided by which thefts the model's amounts reach); TLC = Python at every sampled point |
| Funded | 0.3.4 without SPEC-131's term (SPEC-127 to SPEC-129) | 62,251 | 62,251 | both: OverClaimSeesTheft |
| Funded | 0.3.4 (SPEC-127 to SPEC-131): capability none, A, B, both; pause, release, settlement | 495,340 | 495,340 | both clean |
| Ledger | Theorem V′ through deposits, transfers with fees, exits, queue, funded-note spend, freeze, voiding, settlement, forgery | 151,575 | 151,575 | both clean |
| Ledger | without SPEC-131's term | 1,069 | 1,069 | both: OverClaimIsForged |
| Fees | 0.3.4 with fee income | 23,874 | 23,874 | both: ExtractionWithinWindowCaps (O-4); the stated bound holds |
| Fees | O-4 fix (fee budget per window) | 20,456 | 20,456 | both clean |
| Vectors | `safety.json` 0.3.4, the nine kinds 0.3.4 added or changed | 61 vectors | 61 vectors | every field of every vector agrees in both; incentive-region verdicts = Horizon model, 14 of 14 |

### SPEC-131: the fix holds

- **Reproduced** (`horizon/0.3.4 without SPEC-131's term …`, amounts in YEC, cap `C0` = 21,000, the pool full at 21,000 of which 1,000 the unspent funded note): firing the root at once pays 1 + min(2,099, 3,145 + 1,000) = 2,100; withdrawing 2 at once and then firing pays 2 + 1 + min(2,098, …) = 2,101, since `O = max(0, 20,000 − 20,998) = 0`. The attack the specification states (steal 500, fire) pays 2,550 against 2,100 at a reachable full pool (see V-1 for its figures).
- **Fixed rule clean** in Horizon (one window, cap `C0` and the 0.3.4 grid: 1,296 points with the canary value in `B`) and in Funded (`OverClaimSeesTheft`: at every settlement `O` is at least the over-claim by accounting, `claimed by the adversary + taken out − Alice's unclaimed value − CANARY_VALUE once the adversary spent the note`; 495,340 states, every capability). Ledger shows the identity behind it: with SPEC-131's term, `O` at the settlement equals the forged value exactly whenever every claimable value is claimed (`OverClaimIsForged`).
- **Search for what the new `O` does not see.** The models give the forger every strategy they hold: immediate and maturing theft over every horizon, claiming its voided outputs or not, firing the root, or spending the funded note itself with the output note backed (`CANARY_VALUE − BOUNTY_AT_CLAIM`) or empty, claimed or not. With SPEC-131 nothing beats firing at once inside the region; the only value that still hides theft is honest value nobody claims (`L`, item 1 of §13.3.4, constraint R2), as before. Spending the funded note with an empty or unclaimed output note leaves `CANARY_VALUE − BOUNTY_AT_CLAIM` unclaimed with `u = 0`, which hides that much theft, but the forger gives up exactly that claim, so the gain is never positive (`horizon/0.3.4 with SPEC-131, the forger may spend the funded note`: clean). Not modelled and argued only: fee income routed to the canary reserve (it lowers `B_f` one for one and raises `A` by 2 %, so `λ·O` grows faster than `A`); the forger's own deposits (claimed back at face, they raise `E` for firing at once as much as after theft).

### I-4. Without SPEC-131 the unspent funded note hides theft; with the funded-note spend available it matters only where `BOUNTY_MIN` binds

**Provenance:** Original (the Ycash developers, 2026), `models/horizon.py`; it confirms and bounds the specification author's SPEC-131.

- Rule at fault (0.3.4 before SPEC-131, i.e. SPEC-127 applied alone): `O = max(0, V − B_f)` with `B_f` holding `CANARY_VALUE` that nobody can claim.
- Trace 1 (`horizon/0.3.4 without SPEC-131's term: root fired after a theft …`): above, 2,101 against 2,100; the gain grows with the theft up to `CANARY_VALUE` (656 at once: 2,690).
- A forger who broke both systems can also spend the funded note at once, which pays it `BOUNTY_AT_CLAIM` now, its output note `CANARY_VALUE − BOUNTY_AT_CLAIM` in the settlement and the deferred part: `CANARY_VALUE + min(E − n, A + n)` (3,099 YEC at a full pool at `C0`, against 2,100 for the root). Against that option the masking gains nothing while `E` falls with the theft (`(1 − σ)T ≤ CANARY_VALUE − n`), but where `BOUNTY_MIN` binds `E` does not fall, and stealing exactly `CANARY_VALUE` and firing the root beats it by `n`. Trace 2 (`… funded note available, BOUNTY_MIN binds`, units of 21 YEC, pool half full, `CANARY_VALUE` 48): withdraw 15, 2, then 31 at once in the next window (48 in all), fire the root: 48 + 1 + 49 = 98 against 97 for spending the note at once.
- Fix: SPEC-131 as written (`O = max(0, V + CANARY_VALUE × u − B_f)`). Checked clean in every configuration above. The funded-note spend is also unavailable during a pause (it is a transfer) while the root claim is not, so SPEC-131 is needed whatever the bound on trace 2.

### I-5. The incentive region at 0.3.4: the remainder holds the funded note, and the funded-note spend is the forger's best act

**Provenance:** Original (the Ycash developers, 2026), `models/horizon.py` (`region()` extended, 0.3.4 grid).

- Rule at fault: §13.3.1's explanation of R1 (SPEC-130) at the provisional values, and R1's `D = min(E − n, A + L)` with `A` the sources outside the pool. Since SPEC-127 the pool holds `CANARY_VALUE`, nobody claims it while the note is unspent, and the settlement's remainder `R`, the third bounty source, holds it. The root canary can be fired only while the note is unspent (spending it freezes the pool), so firing the root at once pays `n + min(E − n, A + CANARY_VALUE + L)`.
- Re-derived region (provisional values, `N = 1`, `λ = 2`, `L = 0`, `β` over `B` with the note included; closed form = model at every grid point):

  | | spec text (I-3 at 0.3.3) | root firing, 0.3.4 | the forger's best act, 0.3.4 (funded-note spend allowed) |
  |---|---|---|---|
  | windows | one only | one only (two hold only for `B ≤ BOUNTY_MIN − n`) | one only (two hold only for `B ≤ 2,048` YEC) |
  | `BOUNTY_MIN` covers every pool | caps up to about `1.6 C0` | caps up to `1.598 C0` (33,568 YEC): confirmed | caps up to about `3.12 C0` (65,500 YEC) |
  | least pool fraction above that | 31.25 % | 31.25 % (31.24 % to 31.26 % on the grid): confirmed | from 16.1 % at `3.14 C0` rising to 23.7 % at `6.3 C0` |
  | largest cap | about `4.79 C0` | about **`6.32 C0`** (132,671 YEC: `Ks ≤ A + CANARY_VALUE`) | about `6.32 C0` |

  Model checks: `cap 6 C0 full, one window` clean, `cap 6.5 C0` violated (both checkers).
- So the text's "one window only" and "31.25 %" and "about `1.6 × RATCHET_C0`" stand; "only up to a value cap of about `4.79 × RATCHET_C0`, above which `Ks` exceeds the sources `A`" understates the region: with the note unspent the sources at settlement include it.
- Fix (specification text, §13.3.1). Either keep R1 as a sufficient condition and say so, or count the note. Proposed: "`D = min(E − n, A + CANARY_VALUE + L)` (what firing the root at once pays beyond `n`: the funded note is unspent whenever the root can be fired, and its value is in the remainder `R`, a bounty source, §13.3.9)", and in the explanation "…and only up to a value cap of about `6.32 × RATCHET_C0`, above which `Ks` exceeds the sources `A + CANARY_VALUE`. A forger who broke both systems can instead spend the funded note at once, which pays it `CANARY_VALUE + min(E − n, A + n)`; against that act the region is wider (every pool up to about `3.12 × RATCHET_C0`), but a forger who fires during a pause has only the root, so R1 is stated for the root."

### O-4. Fee income is outside the gross cap: a forger extracts through fees faster than `K`

**Provenance:** Original (the Ycash developers, 2026), `models/fees.py`.

- Rule at fault: §13.3.5 counts withdrawals, served queue entries and released exit claims to `G`, not fees; §13.3.2 debits every applied transfer's fee from `B`; §13.3.3 pays it to the coinbase (host outputs up to `HOST_SHARE_MAX_PERMILLE`, the miner the rest less the reserve share). The bound keeps it as `φ · max(0, E_m − a)` with `φ` "the fee income per block", which no rule bounds below what the block weight allows.
- Size at the provisional values: a bundled transfer record is at least 200 bytes (§15.1) and pays up to `8 × BASE_FEE` = 0.008 YEC (§16.1); W5 leaves bundles 1,982,544 block bytes, so a block can apply several thousand bundled transfers. Fee income exceeds `K` (2,625 YEC at `C0`) in one window as soon as a block carries more than `K / (1,152 × 0.008 YEC)` ≈ 285 such transfers; at 5,000 per block it is about 46,000 YEC per window, about 17 times `K`. A forger collects it as the miner, or without mining as the host of its own bundles (half of it, `HOST_SHARE_MAX_PERMILLE` = 500). Each forged transfer withdraws nothing (`vb_out = 0`, so nothing counts to `G`) and pays its fee from honest backing.
- Trace (`fees/spec 0.3.4 …`, `K` = 2, `Ks` = 1, windows of 2 blocks, `M` = 2, fee income 1 per forged transfer, 2 transfers per block): block 0: break, withdraw 2 (maturing) with fee; block 2: frozen at its start, the matured withdrawal and fee output spent first: 3 extracted in window 0 against `K` = 2. The stated bound (with `φ` = 2, the most one block pays) holds at every state; what fails is the purpose of the gross cap.
- Fix (specification text, §13.3.5, new item after "Fees"): "**Fee outflow.** Per window the node keeps `F`, the fee income paid out of the pool (the miner's part and every host output, §13.3.3), starting at 0, and `Kf = floor(K × OUTFLOW_FEE_PERMILLE / 1000)` read at the window's first height. Of a block's fee income `x` (after the reserve share), `p = min(x, Kf − F)` is paid: each host output `P_s` becomes `floor(P_s × p / x)` and the miner's part is `p` less their sum; `x − p` is paid into the canary reserve; `F += p`." In the bound, replace `φ · max(0, E_m − a)` by `Σ_{w ∈ W(a, E_m)} Kf(w)`. `OUTFLOW_FEE_PERMILLE` is a safety parameter calibrated in step 1.7 against honest fee volume (provisional 1000, `Kf = K`). Checked clean (`fees/O-4 fix`, `Kf = K/2`): extraction within `Σ Ks + Σ (K − Ks) + Σ Kf` and within `K + Kf` per window. Value sent to the reserve was debited from `B`, so it raises `O` one for one and `A` by as much: with `λ ≥ 2` it never pays a forger. Counting fees to `G` instead was rejected: a miner could fill `G` with fee income paid to itself at the cost of the reserve share and queue every honest withdrawal.
- Until the fix, the bound's `φ` must at least be defined as the most fee income one block can pay out (`N_b × (8 × BASE_FEE + LEAF_PROOF_FEE)`, `N_b` the most transfers a block can apply), which the model confirms is a valid bound.

### Theorem V′ in frozen mode: holds (no finding)

`ledger` states Theorem V′ of `statement-theorem.md` as invariants: `TheoremVPrime` (no forgery, settlement not started: `Σ S = B − X`, `X` counting held exit claims and, in frozen mode, voided outputs, voided queue entries and exits released in frozen mode); `ForgeryIsTheGap` (`Σ S + X − B` equals the forged value at every state before the settlement pays); `OverClaimIsForged`; `ClaimsAtMostFace`; `SolventPaysInFull`; conservation of transparent value, `B`, the reserve, maturing outputs and the queue. Events: deposits, transfers with and without withdrawal and with fees (reserve share and maturing fee outputs), exit reveals, releases in normal mode (immediate, maturing or queued) and in frozen mode, queue service, maturity, the funded-note spend (exempt withdrawal, frozen at once), freezes voiding outputs, fee outputs and the queue, forged withdrawals and forged notes, and the settlement. Clean at 151,575 states in both checkers (four blocks, two transactions per block, `CANARY_VALUE` 2, fees 0 or 2 with half to the reserve). The proof's event list in `statement-theorem.md` is complete for these events; fee outputs voided at a freeze enter `X` like any voided output.

### O-3 with fee income (no finding against the bound as stated)

With `φ` the most fee income one block pays the forger, §13.3.5's 0.3.4 bound holds at every state of `fees/spec 0.3.4` (`ExtractionWithinStatedBound`, 23,874 states, both checkers), the freezing block's convention as in Outflow. The defect is O-4: `φ` is not small.

### V-1. Vector agreement, and one example outside the ratchet

**Provenance:** Original (the Ycash developers, 2026), `models/vectors.py`, `tla/Vectors.tla`.

- All 61 vectors of the nine kinds 0.3.4 added or changed (incentive-region 14, funded-note-firing 8, extraction-bound 6, bounty-netting-trace 5, over-claim 5, canary-value-masking 3, extraction-trace 2, settlement 10, bounty-shares 8) agree field by field in both checkers, recomputed from the specification text (the TLA+ form in exact base-10^4 arithmetic, since TLC integers stop at 2^31; a mutation of one field per kind is caught). The 14 incentive-region verdicts equal the Horizon model's. `M` doubling in `extraction-trace` cannot be checked (the vectors give no `B`); both traces use `M` = 1,152.
- Against the specification text, not the vectors: §13.3.4 and SPEC-131 say "at a full pool at `RATCHET_C0` a finder who stole 500 YEC and fired the canary root received 2,650 YEC against 2,200". That pool holds 22,000 YEC (21,000 honest plus the note), above `cap = 21,000` at `RATCHET_C0`; §13.3.6 refuses it (honest deposits stop at `cap − CANARY_VALUE`, SPEC-127). The `canary-value-masking` vectors state no cap and are reachable from about 4,940 blocks after activation. Fix (text): "at a full pool at `RATCHET_C0` (21,000 YEC, the note included) a finder who stole 500 YEC and fired the canary root received 2,550 YEC against 2,100 for firing at once (1,550 under SPEC-131)", or name the cap 22,000 YEC.
- The `bounty-netting-trace` and `incentive-region` vectors leave the funded note out of the remainder `R` (the pool there has no note); under 0.3.4 a full pool's remainder holds `CANARY_VALUE` (I-5). Their verdicts are unchanged at every vector; their payoff figures are those of a pool without the note. A note in §14 saying so would prevent a reader from taking them as 0.3.4 settlements.

### Modelled versus assumed (0.3.4)

**Modelled:** the funded note's value in `B` and in the remainder; SPEC-129 and SPEC-131; the forger's choice between the root and its own funded-note spend, output note backed or empty, claimed or not; Theorem V′ with fees, the reserve share, exits, the queue, voiding and settlement; fee income as miner or host with maturity and voiding; the 0.3.4 vectors.

**Not modelled:** a rising cap inside Fees and Horizon (Outflow covers it); the pause in Fees and Ledger; several finders; reorgs in Ledger (Bundle covers undo); `M` doubling; bucket seniority in Ledger (one bucket); the funded-note spend's own fee in Funded and Horizon. Funded keeps the pro-rata floors in the remainder `R` (§13.3.9 sets `R = 0` after a pro-rata bucket): its bounty sources are larger by at most the floors, so its clean results are, if anything, conservative for the forger.

## Provenance of the earlier findings (added for 0.3.4)

The findings before 0.3.1 predate the provenance rule. Each is labelled here: the model that found it and its label. Sources consulted for every "Original" label: the plan (revision 6), the step 0.9 review, yugen-spec versions 0 to 0.3.4 and their decisions logs, and the titles and abstracts of the 25 documents in the reference collection (none treats these consensus mechanisms). "From memory" marks a known source not in the collection and not re-read for this note.

| Finding | Found by | Provenance |
|---|---|---|
| T-1 one note spent twice in one transfer | `turnstile` (plan-dup-nullifier) | Known mechanism: distinct nullifiers within a transaction is a consensus rule of the Zcash protocol specification (from memory). The finding that the plan omitted it: Original (the Ycash developers, 2026). |
| T-2 reorg undo by transaction contents | `turnstile` (plan-undo-by-contents) | Known mechanism: undo data recorded at connect time, as Bitcoin Core's block undo records (from memory). Its application here (a skipped transfer's nullifier): Original (the Ycash developers, 2026). |
| T-3 overlapping host-fee entries | `turnstile` (plan-host-overlap) | Original (the Ycash developers, 2026) |
| S-1, S-2, S-3, S-4 | `safety` (freeze configurations) | Original (the Ycash developers, 2026) |
| S-5 extraction bound | `safety` (extract) | Original (the Ycash developers, 2026) |
| S-6 starvation by a forger | `safety` (starve) | Original (the Ycash developers, 2026); it relates to the general observation that a rate limit shared by all users can be consumed by one, folklore (from memory) |
| S-7 ratchet formula | `safety` (ratchet functions) | Original finding (the Ycash developers, 2026); the hazard of floating point in consensus rules is folklore (from memory) |
| E-1 / E-3 reveals inside the reorg depth | `exit` (normal, plan and review) | Original finding (the Ycash developers, 2026); the mechanism, front-running a reveal that a reorganisation can undo, is folklore of commit–reveal schemes (from memory) |
| E-2, E-8 | `exit` (normal, plan; review) | Original (the Ycash developers, 2026) |
| E-4 / E-5, E-6, E-7 | `exit` (frozen; frozen incentive) | Original (the Ycash developers, 2026) |
| Q-1 | `safety` (queue) | Original (the Ycash developers, 2026) |
| C-1 | `canary` | Original (the Ycash developers, 2026) |
| P-1 | `safety` (pause-clock) | Original (the Ycash developers, 2026) |
| E-3 on SPEC-30, X-1, X-2, X-3 | `exit` (spec) | Original (the Ycash developers, 2026) |
| B-1, B-2, B-3, B-4 | `bundle` | Original (the Ycash developers, 2026) |
| O-1, O-2 | `outflow` | Original (the Ycash developers, 2026) |
| K-1 | `canaries` | Original (the Ycash developers, 2026) |
| X-4 | `exithold` | Original (the Ycash developers, 2026) |
| W-1, W-2 | `weight` | Original (the Ycash developers, 2026) |
| I-1 | `incentive` | Original (the Ycash developers, 2026); bounty design against a forger who can also steal is not treated by any source consulted |
| K-2, O-3, I-2, I-3 | `funded`, `horizon` | Original (the Ycash developers, 2026), labelled in their sections |
| I-4, I-5, O-4, V-1 | `horizon`, `fees`, `vectors` | Original (the Ycash developers, 2026), labelled in their sections |

### `make check` at 0.3.4 (run 2026-11-19)

Full `make check` run (both checkers, `nice -n 10`, TLC 3 workers): exit 0. Python: 216 configurations and functional checks, `ALL OK`. TLC: 74 configurations, `TLC ALL OK` (state counts equal to Python's wherever both are clean); Horizon sweep 504 sampled points, 0 disagreements; Vectors 61 of 61, no disagreement.

## Findings against yugen-spec version 0.4 (tag `spec-0.4`, `0579f26`)

0.4 changed the safety rules in five places, none model-checked as specified: SPEC-148 (fee budget `Kf`, provisional `OUTFLOW_FEE_PERMILLE` = 1000), SPEC-135 and SPEC-154 (the anchor block hash in the transfer hash, no anchor below activation, §8.4's reorganisation rules), SPEC-150 (one consensus mode per scheme), SPEC-147 (a precomputed single-system canary claim as a pause switch). New models: `fees` class `Fees04` and `FeeIncentive`, `anchor` (`Reorg`, `Withhold`), `scheme`, `pauseswitch`; `vectors` extended to the 0.4 kinds of `safety.json` and to `bundle_rules.json` kinds `weight` and `leaf-size`. Each in both checkers (`tla/Fees04.tla`, `FeeIncentive.tla`, `Anchor.tla`, `Withhold.tla`, `Scheme.tla`, `PauseSwitch.tla`, `Vectors.tla`); state counts equal wherever TLC explores to the end.

**Provenance.** Every result below is **Original (the Ycash developers, 2026)**, found or checked by the model named with it. Sources consulted before so labelling: yugen-spec 0.4 (`yugen-protocol.md` §7.2, §7.3, §8, §11.1.1, §13.2, §13.3.3, §13.3.5, §13.3.7, §13.3.10, §16.2, §18.1, §19; `decisions.md` SPEC-133 to SPEC-155; `CHANGELOG.md`), the earlier findings in this file, and the titles and abstracts of the documents in the lead architect's reference collection (none treats outflow caps, fee budgets, anchor windows under reorganisation, scheme migration or pause rules; no paper is cited). Selfish mining as a strategy is folklore of proof-of-work (from memory; not in the collection, not re-read); what is ours is its bound on the anchor window here. The rules checked are the specification author's (SPEC-135, SPEC-147, SPEC-148, SPEC-150, SPEC-154); SPEC-148 itself is our O-4 fix as the specification adopted it.

| Model | Configuration | Python states | TLC states | Verdict |
|---|---|---:|---:|---|
| Fees04 | 0.4 as specified: `Kf = K` (permille 1000), forger as miner or as host (`floor(P × p / x)`), excess to the reserve, `F_w` undone, reorganisation depth 1 | 694,372 | 694,372 | both clean (0.4 bound with `Σ Kf`, `K + Kf` a window, `F_w` equals the chain's fee payments, budget never exceeded) |
| Fees04 | reorganisation depth 2 | 375,135 | 375,135 | both clean |
| Fees04 | permille 500 | 146,603 | 146,603 | both clean |
| Fees04 | `F_w` left out of the undo record | 1,685,850 | (stops at the violation) | both: FwMatchesChain |
| Fees04 | attainment (`extracted < K + Kf` per window) | 694,372 | (stops) | both violated: `K + Kf` is reached |
| Fees04 | O-5 fix (per-block budget, no `F_w`) | 302,820 | 302,820 | both clean |
| FeeIncentive | 0.4 window budget, the first miner pays itself | 17 | (stops) | both: EveryMinerPaidItsShare (O-5) |
| FeeIncentive | O-5 fix | 5 | 5 | both clean |
| Anchor | 0.4: block hash, activation bound, mempool rule, wallet rule, miner's choice of hashes, replayer, reorganisations of depth 2 | 154,838 | 154,838 | both clean |
| Anchor | 0.3.4's rule (root only, no activation bound) | 87,802 | (stops) | both: AcceptedOnlyWithAnchorBlock, NoAnchorBelowActivation |
| Anchor | 0.4 without the wallet rule / without the mempool rule | 6,418 / 17,540 | (stops) | both: PaymentRecoverable (A-2) |
| Withhold | `Wa` 2..4, `R` 0..3 | 10,386 to 51,057 | equal | both clean at `Wa + R − 1` honest blocks |
| Withhold | `Wa` 3, `R` 2, bound `Wa + R − 2` | 12,182 | (stops) | both violated: the bound is attained (A-1) |
| Scheme | 0.4 (SPEC-150) across `H2`, `D2` | 24 | 24 | both clean |
| Scheme | one consensus mode (S1) / PC-1 from the proof (R-29) / sender pays scheme 2 before `H2` | 24 / 24 / 28 | 24 / 24 / 28 | both reproduce: no live circuit for scheme 1 after `D2` / mode confusion / stranded until `H2` |
| PauseSwitch | 0.4, held system A claim, miners' signal, one release | 586 | 586 | both: only NoSignalRefusedByCanaryCooldown (P-2) |
| PauseSwitch | 0.4 with a genuine system B claim | 1,088 | 1,088 | both: only P-2 |
| PauseSwitch | P-2 fix, without and with B | 1,191 / 2,228 | 1,191 / 2,228 | both clean |
| Vectors | `safety.json` 0.4 (70 of the 0.3.4 and 0.4 kinds) and `bundle_rules.json` 0.4 (`weight` 20, `leaf-size` 12) | 102 vectors | 102 vectors | every field agrees in both (V-2) |

### SPEC-148 as specified (no defect in the rule; worst case and parameter)

- **Checked as specified** (`fees/0.4 as specified`, both checkers): `Kf = K`, the block's fee income `x` cut to `p = min(x, Kf − F_w)`, the host's output `floor(P_s × p / x)` (`P_s = floor(500 × x / 1000)`, the forger as host of its own bundles) or the whole `p` (the forger as miner), `x − p` to the reserve, the fee output maturing and voided like a withdrawal, `F_w` restored by every disconnect (depth 1 and 2). Invariants: the 0.4 bound `Σ_{W(a,E+1)} Ks + Σ_{W(a,E_m)} (K − Ks) + Σ_{W(a,E_m)} Kf` (`ExtractionWithinStatedBound`); `K + Kf` per window touched; `F_w` equal to the fee payments of the window's blocks on the current chain; no window pays more than `Kf`. Clean. With `F_w` left out of the undo record the total drifts from the chain (`FwMatchesChain`, trace: connect a block paying 2, disconnect it, `F_w` stays 2): it errs on the safe side (the budget shrinks), but an honest miner then loses fee income and nodes that differ in it disagree on the coinbase, so `e908dc8`'s line is needed.
- **Largest extraction a window.** `K + Kf`, and it is attained (`fees/0.4 attainment`; `max_per_window`: 8 units over two windows touched at `K = Kf = 2`). Trace (units, `K` = 2, `Ks` = 1, `Kf` = 2, windows of 2 blocks, `M` = 2): block 0 break; block 1 two forged transfers withdrawing 1 each with fee 1 (one immediate, one maturing), fee income 2 paid to the forger as miner; block 2 the same in window 1; block 3 spend matured 3; block 4 freeze, spend matured 3: 8 extracted = 2 × (K + Kf). **At permille 1000 a forger who has broken both systems extracts `2K` a window (5,250 YEC at `RATCHET_C0`): withdrawals `K` and fees `Kf = K`.**
- **Recommended provisional value: 250, not 1000.** The constraint to give calibration (step 1.7): `OUTFLOW_FEE_PERMILLE ≥ 1000 × F_h / K`, with `F_h` the honest fee income a window at the load the release is designed for, and the forger's rate is `K × (1 + OUTFLOW_FEE_PERMILLE / 1000)`. Fee income does not grow with the cap while `K` does, so the constraint loosens as the ratchet runs. At `RATCHET_C0`, `BASE_FEE` and the 2 % reserve share, honest fee income is 1.129 YEC a window per bundled transfer a block on average, so 1000 binds only above 2,325 transfers a block (54 % of the 4,345 capacity) and 250 above 581 (13 %); a new pool's honest volume is far below either (not measured: an estimate from the capacity figures of §16.2, to be replaced by step 1.7's measurement). 250 cuts the forger's rate from `2K` to `1.25K` and costs honest miners nothing below 581 transfers a block. Text fix (§13.3.10 and §18.1, finding O-6 below).

### O-5. One fee budget per window lets the first miner of a window take every later miner's fee income

**Provenance:** Original (the Ycash developers, 2026), `models/fees.py` (`FeeIncentive`, `Fees04` with `kfmode="block"`).

- Rule at fault: §13.3.5 "Fee outflow" and §13.3.3: `p = min(x, Kf − F_w)`, `F_w` shared by the window's 1,152 blocks.
- Trace (`fees/O-5: under the window budget …`, `Kf` = 4, 4 blocks, honest fee income 1 a block): block 0's miner adds its own transfers paying 3 of fee income from its own notes; `p = 4`, all paid back to it as the miner (its cost is the reserve share, `floor(F × 20 / 1000)`, and the use of its notes for `M` blocks). Block 1: honest fee income 1, `p = 0`, all to the reserve; so for every later block of the window. At the provisional values the miner of a window's first block exhausts `Kf` = 2,625 YEC for about 54 YEC of reserve share, and for the remaining 1,151 blocks no miner earns anything for including a Yugen transfer, while other transactions still pay for the same block weight: the pool's inclusion rests on miners working for nothing. Honest load does the same from the 617th block of a window at full blocks (the specification's own `fee-outflow-window`); §16.2's "capacity is unchanged" holds for validity, not for the incentive.
- Fix (specification text, §13.3.5 "Fee outflow", replacing the window counter): "Per block the pool pays out at most `kf = floor(Kf / OUTFLOW_WINDOW)` of fee income, `Kf = floor(K × OUTFLOW_FEE_PERMILLE / 1000)` read at the window's first height. Of a block's fee income `x` (after the reserve share), `p = min(x, kf)` is paid: each host output `P_s` becomes `floor(P_s × p / x)` and the miner's part is `p` less their sum; `x − p` is paid into the canary reserve." `F_w` and its undo entry are dropped (§13.3.2); §13.3.3's payment rule reads `p = min(x, kf)`; the bound is unchanged (`Σ_{W(a,E_m)} Kf` still bounds it: a window has `OUTFLOW_WINDOW` blocks). `fee-outflow` vectors restated with `kf`; `fee-outflow-window` binds in every full block (at 1000: 2.28 YEC paid, 4.26 YEC of income) instead of from block 616. Checked clean (`fees/O-5 fix`, 302,820 states; `FeeIncentive` block mode: every miner paid `min(x, kf)`).

### O-6. The rate a forger extracts is `K + Kf` a window, not `K`

**Provenance:** Original (the Ycash developers, 2026), `models/fees.py` (attainment configuration).

- Rule at fault (text): §13.3.10 "limit the **rate** at which value can leave the pool (`K` a window)" and §18.1 "the gross cap `K` a window … drain the whole pool at that rate … `K` a window". Since SPEC-148 fee income is outside `G` and bounded by `Kf`; the attained worst case is `K + Kf` (`2K` at the provisional 1000).
- Fix (text, both places): "… limit the rate at which value can leave the pool (`K + Kf` a window: withdrawals within `K`, fee income within `Kf`, §13.3.5) …".

### SPEC-135 and SPEC-154: fresh statements under reorganisations (clean), with two findings on the window

`anchor/0.4` (both checkers): a chain whose miners choose each block's hash (two variants a height) and its transfers, reorganisations of depth up to 2 below the highest tip, a quiet stretch (the root unchanged), one honest wallet anchoring at `tip − AMD`, a replayer resubmitting every version it saw and a transfer anchored below activation. Clean: no transfer is on a chain whose block at its anchor height differs from the one it committed to (`AcceptedOnlyWithAnchorBlock`), none anchors below activation, the note is spent at most once, every mempool transfer is valid for the next block (§8.4's eviction and expiry), and the honest payment is at every state applied, pending and valid, or re-makeable (`PaymentRecoverable`). Under 0.3.4's rule the replayer's old transfer is accepted on a chain that replaced its anchor block in a quiet stretch (trace: anchor at 1 on block `a`, disconnect 2 and 1, mine 1 as `b`, the old transfer is valid on `b` by the root alone) and the `E_20` statement is accepted: both closed by 0.4. The honest payment is lost only without the wallet rule.

#### A-1. A forging miner's window is up to `ANCHOR_WINDOW + REORG_DEPTH_MAX − 1` honest blocks, by reorganising after the window closed, without withholding the anchor block

**Provenance:** Original (the Ycash developers, 2026), `models/anchor.py` (`Withhold`), `tla/Withhold.tla`.

- Rule at fault (text): §7.3 "a generic forgery against any statement but a canary claim must be found after its anchor block exists, inside the anchor window (at most 96 blocks)" and the selfish-mining note (the window "stretched by the withholding time"); §18.1 (S) repeats it. Validity is by height (§8.1), so a miner that wins a reorganisation of depth `d` includes a transfer anchored at `h_a` at height `h_a + 96` after the honest chain has passed it by `d` blocks.
- Model: block arrivals, honest or the attacker's; the attacker may withhold, release a longer branch replacing at most `R` public blocks, withhold again, and mine its forgery at `h_a + k`, `1 ≤ k ≤ Wa`. Measured: honest blocks found between the attacker learning `hash(h_a)` and mining the forgery, on a run where the forgery ends on the chain. Maximum `Wa + R − 1` at every point checked (`Wa` 2 to 4, `R` 0 to 3), attained; with `R = 0` it is `Wa − 1`, everyone's window. Trace (`Wa` 3, `R` 2): the attacker publishes `h_a`; honest blocks at `h_a+1`, `h_a+2`, `h_a+3`, `h_a+4` (the window closed for everyone at the third); the attacker, forked after `h_a+2`, mines the forgery at `h_a+3` and two more blocks and releases, replacing two public blocks: the forgery had 4 honest blocks of time, against 2. Withholding `h_a` itself adds nothing beyond this. Arrivals in all are not bounded (the attacker's abandoned blocks are time in which no honest block came), so the window is stated in honest blocks.
- At the specification's values: 96 + 99 − 1 = 194 honest blocks for a miner that can win a 99-block race, 95 for everyone else. The attacker must out-mine the honest network over the replaced stretch, which below half the hash rate succeeds with a probability falling exponentially in `d` (from memory: the Nakamoto race; not derived here).
- Fix (text, §7.3 and §18.1): "A miner able to win a reorganisation of depth `d ≤ REORG_DEPTH_MAX` can mine a transfer anchored at `h_a` up to `d` blocks after the honest chain passed `h_a + ANCHOR_WINDOW` (validity is by height, §8.1), and one that withholds blocks gains likewise; so a generic forgery must be found within `ANCHOR_WINDOW + REORG_DEPTH_MAX − 1` honest blocks of its anchor block (194 at the provisional values), at the cost of winning that race." The soundness arithmetic of §18.1 should use that figure. No consensus change is proposed: refusing such transfers would need a node to remember a chain it left, which is not consensus state.

#### A-2. The wallet rule depends on the node's mempool rule

**Provenance:** Original (the Ycash developers, 2026), `models/anchor.py` (`anchor/0.4 without the mempool rule`).

- Rule at fault: §8.4 "a wallet whose transfer was dropped this way makes it again". A wallet that judges "dropped" by its node's mempool never re-makes a transfer whose anchor block was replaced if that node keeps it (trace: transfer at anchor 1, disconnect 2 and 1, reconnect 1 with another hash: the dead transfer stays in the mempool, `PaymentRecoverable` fails). A remote or older node may not apply the mempool rule.
- Fix (text, §8.4 wallet rule, first sentence): "A wallet treats its transfer as dropped when it is not on the chain and the block at its anchor height on the chain it follows has another hash than the one the transfer committed to, or its anchor has expired, whatever a mempool shows; it then makes it again …". Checked: with the mempool rule the model is clean either way.

### SPEC-150: one consensus mode per scheme (clean)

`scheme/0.4` (both checkers): at every height of a run across `H2` (scheme `0x02` accepted, `auth_mode[2] = 0`) and `D2` (`auth_mode[1] = 1`), every presentation of every circuit (scheme 1 or 2, mode 0 or 1) under either flag with any of the four mode bytes is accepted only when it is a proof of the flag's scheme in that scheme's consensus mode (`NoCrossSchemeAcceptance`), and every unspent note has a live circuit of its scheme its owner can use, so every note can leave by a proof-based spend (`OwnerCanProve`, `NotesLeaveByProof`; the exit not counted). Reproduced: the one-mode rule before SPEC-150 leaves scheme-1 notes no circuit after `D2` (review S1); PC-1 taken from the proof's byte accepts a mode-1 proof while mode 0 is in force (R-29). A note paid to a scheme-2 address before `H2` (consensus cannot see an output's scheme; only §19 item 6's sender rule and the decoders' refusal prevent it) is stranded until `H2`, never for good if `H2` comes, and leaves by the exit if it never does. Canary claims follow PC-1 with their own scheme (§13.2.1) and are the same predicate. Not modelled: bundles (rule B1, single-scheme, a circuit rule).

### SPEC-147: the pause switch

`pauseswitch` (both checkers): an attacker holding a system A claim (an `E_A` collision) fires it in any block; miners may signal in any block; one release clears the record; optionally a second party holds a genuine system B claim. Clean: a single claim never freezes (frozen only when both systems' claims stand), the attacker gets at most one accepted claim per release epoch, and the blocks paused by its claim alone are at most `PAUSE_BLOCKS + 1` per claim. **Worst case:** per release epoch, one canary pause of `PAUSE_BLOCKS + 1` = 1,153 blocks (no deposits, transfers, bundles, withdrawals or queue service; maturity clocks stop; exits commit and reveal), extendable only by the miners, plus (P-2 below) a cool-down of `PAUSE_COOLDOWN` = 1,152 blocks during which miners cannot start a pause; if system B's claim stands at that moment, a freeze, settled in full while solvent. The specification bounds it per release; it does not bound it across releases unless the release that clears the record also changes what the switch was made for. Not modelled, argued from §7.3: a canary claim's transfer hash covers `BRANCH_ID` and `anchor_height`, so a precomputed claim is valid only within `ANCHOR_WINDOW` blocks of the anchor height chosen when it was computed and under one branch identifier: "fire it when it chooses" (§13.2.1) is "fire it within 96 blocks of a height it chose in advance"; holding several firing times costs one `2^128` collision each. Text fix (§13.2.1, the switch paragraph): "… a held claim fires only within `ANCHOR_WINDOW` blocks of the anchor height it was computed for and under one `BRANCH_ID`; a release that clears a system's record MUST change that system's public-input transport or the branch identifier, so that no claim computed before it fires after it."

#### P-2. A canary pause's cool-down refuses the miners' signal at a time the attacker chooses

**Provenance:** Original (the Ycash developers, 2026), `models/pauseswitch.py`, `tla/PauseSwitch.tla`.

- Rule at fault: §13.3.7 "Canary pause": a single-system claim "sets … `cool_end = end + PAUSE_COOLDOWN`, whatever the cool-down".
- Trace (`P` = 2, `C` = 2): block 0, the held A claim: pause to 3, `cool_end` 5; blocks 1, 2 paused; block 3, the miners signal: refused, `3 < cool_end`. At the provisional values the holder of the switch fixes a stretch of 1,152 blocks, starting 1,153 blocks after it fires, in which the miners' signal cannot start a pause, whatever they then see (a drain by a forger who claims no canary, §13.3.10, is exactly what the signal is for). Miners can avoid it only by renewing the canary pause before it ends, without knowing whether they will need to.
- Fix (specification text, §13.3.7): "**Canary pause (SPEC-85).** A single-system canary claim accepted in a block at height `h` … sets `end = max(end, h + PAUSE_BLOCKS + 1)` and leaves `cool_end` unchanged, whatever the cool-down …". The cool-down then follows only pauses the miners started or renewed, as before canaries existed. Checked clean with and without a genuine B claim (`pause switch/P-2 fix`, 1,191 and 2,228 states, both checkers); the per-claim bound and the freeze rule are unchanged.

### V-2. Vector agreement at 0.4

**Provenance:** Original (the Ycash developers, 2026), `models/vectors.py`, `tla/Vectors.tla`.

All 102 vectors agree field by field in both checkers: the 70 `safety.json` vectors of the 0.3.4 and 0.4 kinds (0.4: `fee-outflow` 6, `fee-outflow-window` 1, `fee-outflow-trace` 2, `extraction-bound` 6 and `extraction-trace` 2 with the `Σ Kf` term; `bound_0_3_4` and `fee_term` recomputed), and every `bundle_rules.json` `weight` (20) and `leaf-size` (12) vector from §16.2's W1 to W5 in order (the 0.3.4 and 0.3.3 results from those versions' limits). TLA+ recomputes `fee-outflow-window` in closed form (first over-budget block `floor(Kf / x)`), Python block by block. A one-field mutation of each new kind is caught by both. No mismatch, so no finding against either side. Note: `extraction-bound`'s `single_window_k_bound` keeps the 0.3.4 form with `φ` and without `Kf`; it is a comparison field and nothing reads it, but under O-5 or not, a reader comparing it with `bound` compares two rules.

### Modelled versus assumed (0.4)

**Modelled:** SPEC-148 at `Kf = K` and `K/2` with host scaling, reorganisations and the undo of `F_w`; the inclusion incentive under the window budget; anchors with block hashes, the activation bound, the mempool and wallet rules, miners' choice of hashes, replay and reorganisations; the forging miner's window under withholding and reorganisation; per-scheme modes across `H2` and `D2`; the pause switch with signals, releases and a genuine second claim; the 0.4 vectors.

**Not modelled:** probabilities (the reorganisation race, A-1, is bounded combinatorially, not priced); a rising cap and honest fee demand in Fees04 (the incentive model has honest fees, Fees04 only the forger's); bundles in Anchor and Scheme (single-scheme rule B1, host re-proving); the anchor grid (`mod 16`) and slots, taken as every height; the 2 % reserve share at unit amounts (0 there; the vectors check the arithmetic); `M` doubling; the bundle-only halt beside the pause switch; a precomputed claim's anchor-height binding (argued from §7.3, not modelled).

### `make check` at 0.4 (run 2026-11-19)

Full `make check` (both checkers, `nice -n 10`, TLC 3 workers, `-Xmx3g`): exit 0. Python: every configuration and functional check `ok`, `ALL OK` (the new 0.4 models included). TLC: 100 configurations, `TLC ALL OK` (state counts equal to Python's wherever both explore to the end); Horizon sweep 504 sampled points, 0 disagreements; Vectors 102 of 102, no disagreement. Log: `target/logs/make-check-0.4.log` (not committed).

## Re-check at yugen-spec 0.4.1 (tag `spec-0.4.1`, `dd16ed6`)

0.4.1 applies this file's findings against 0.4 (SPEC-156 to SPEC-162). The models were moved to 0.4.1's rules and each finding re-checked; the four points where the specification went beyond our text (SPEC-158's per-block reading of `F_h`, SPEC-159's wait, SPEC-162's per-release bound, the new vector kinds) were modelled. Changed or new: `fees` (`Fees04` at permille 250 with the budget per block, `FeeLoad`), `anchor` (`Reorg` with the 0.4.1 wallet rule, `wallet="0.4.1"`, `resubmit`), `pauseswitch` (`ReleaseRule`), `vectors` (the 0.4.1 kinds of `safety.json` and `anchor.json`), each in both checkers (`tla/Fees04.tla`, `FeeLoad.tla`, `Anchor.tla`, `ReleaseRule.tla`, `Vectors.tla`). The fee-budget design question is in `docs/fee-budget-options.md`.

**Provenance.** Every result below is **Original (the Ycash developers, 2026)**, found or checked by the model named with it; sources consulted before so labelling: yugen-spec 0.4.1 (`yugen-protocol.md` §7.3, §8.4, §13.2.1, §13.3.1, §13.3.3, §13.3.5, §13.3.7, §16.2; `decisions.md` SPEC-156 to SPEC-162; `CHANGELOG.md` 0.4.1; `vectors/safety.json`, `vectors/anchor.json`), the earlier sections of this file, and the titles and abstracts of the lead architect's reference collection (none treats fee budgets, wallet re-make rules or release rules for canary records; no paper is cited). The rules checked are the specification author's. **Draft for refereeing:** the arguments marked "argued" below are not machine-checked.

| Model | Configuration | Python states | TLC states | Verdict |
|---|---|---:|---:|---|
| Fees04 | 0.4.1: `kf` per block at permille 250 (`K` 8, `Kf` 2, `kf` 1), forger as miner or host, reorganisation depth 1 | 63,686 | 63,686 | both clean (bound with `Σ Kf`, `K + Kf` a window, no window paid above `Kf`) |
| FeeLoad | uneven honest load, a recycler in any block, 0.4 window budget | 99 | (stops) | both: PaidIndependentOfOtherBlocks, OthersNeverLose (O-5) |
| FeeLoad | the same under 0.4.1 | 50 | 50 | both clean (every block paid `min(x, kf)`; recycling never gains) |
| Anchor | 0.4.1 wallet rule (SPEC-159), node with the mempool rule | 57,266 | (stops) | both: WalletCanAct (A-3 below) |
| Anchor | 0.4.1 wallet rule with A-3's fix (resubmit) | 57,266 | 57,266 | both clean |
| Anchor | 0.4.1 wallet rule with A-3's fix, node without the mempool rule | 155,052 | 155,052 | both clean (A-2 closed) |
| ReleaseRule | SPEC-162 followed (claims bound to their epoch), without and with a genuine B claim | 1,732 / 2,849 | 1,732 / 2,849 | both clean |
| ReleaseRule | release rule not followed | 2,831 | (stops) | both: NoStaleClaimAccepted, PausesWithinWork (R-1) |
| ReleaseRule | not followed, with a genuine B claim | 4,140 | (stops) | both: also NoFreezeFromStaleClaim (R-1) |
| ReleaseRule | anchor-height floor as the enforcement | 3,064 | (stops) | both: all three (insufficient) |
| Vectors | `safety.json` 0.4.1 (88 of the 0.3.4, 0.4 and 0.4.1 kinds), `anchor.json` 0.4.1 (12), `bundle_rules.json` (32) | 132 vectors | 132 vectors | every field agrees in both (V-3) |

### The findings against 0.4: closed

- **O-5 closed.** `Fees04` at 0.4.1's rule and value (`p = min(x, kf)`, no `F_w`, permille 250) is clean in both checkers, and `FeeLoad` shows what O-5 was about under uneven load with a recycler in any block: under 0.4 a later miner is paid less because an earlier one recycled (trace, `Kf` 6, windows of 3 blocks: block 0 honest income 2 and its miner's own 3, paid 5; block 1 honest income 2, paid 1 where it would have been paid 2), under 0.4.1 every block is paid `min(x, kf)` whatever the others hold. The 0.4.1 `fee-budget-trace` vectors (O-5 at units and at the provisional values, both rules) agree.
- **O-6 closed.** §13.3.10 and §18.1 state `K + Kf`; the bound holds at 250 (`Fees04` 0.4.1; largest extraction by windows touched 5, 15, 17 against `(K + Kf) × n` = 10, 20, 30). Attainment was shown at 0.4 (`2K` at 1000); at 0.4.1 the per-block budget is reached in every block a forger fills, so `K + Kf` is reached in steady state (argued; the model's horizon reaches 19 of 20 over two windows touched at three transfers a block, the break taking a transfer slot, Python only).
- **A-1 closed.** §7.3 and §18.1 carry SPEC-160's figure; the `forgery-window` vectors agree with `ANCHOR_WINDOW − 1 + min(d, REORG_DEPTH_MAX)`, and the two in the models' units (2 and 4) with the `Withhold` model's maximum computed afresh; the `forgery-window-trace` replays step for step in `Withhold` and ends with the forgery on the chain after 4 honest blocks.
- **A-2 closed.** With the 0.4.1 wallet rule the payment is never lost against a node that keeps a dead transfer (no mempool rule: clean, 155,052 states, with A-3's fix; the 0.4 wallet there failed `PaymentRecoverable`).
- **P-2 closed.** 0.4.1's §13.3.7 is the rule `pause switch/P-2 fix` checked (1,191 and 2,228 states); the six `pause-canary-trace` vectors agree under both rules. The vector `signal-then-claim-at-c0` (0.4.1) shows a signal refused at 2,153 by the miners' own cool-down (set at 0, ending 2,304): the canary pause ended inside it. That is not P-2: without the claim the miners would have been refused from 1,152 to 2,304, so the claim shortened the refused stretch.

### Question (a): `F_h` read per block, and `kf` against the forger and the recycler

- **The reading is right.** With the budget per block, a block is paid in full exactly when its own fee income is within `kf`; so the constraint that pays every block at the design load in full must take `kf ≥` the fullest block's fee income, i.e. `F_h = OUTFLOW_WINDOW ×` the fullest block. The window total (the average block) would cut every block above the average (functional check: loads 1, 1, 1, 5 in a window of four; the fullest-block reading cuts none, the window-total reading cuts the fifth unit of the burst). One refinement (text, §13.3.1): state the design load as **fee income per block** (zatoshi after the reserve share) at the fee rate expected at that load, not as a transfer count at `BASE_FEE`: the budget binds on income, and fees rise when blocks fill (581 transfers at `BASE_FEE` bind; 72 at `8 × BASE_FEE`).
- **Against the forger:** sound. A forger's fee take is at most `kf` a block, `OUTFLOW_WINDOW × kf ≤ Kf` a window, as miner or as host (`Fees04` 0.4.1, both checkers, `FeePaidWithinBudget` and the bound).
- **Against the fee-recycling miner:** sound. What a miner is paid depends on its block only, and its own transfers add at most their fees to its pay (`FeeLoad`, `RecyclerNeverGains`, `PaidIndependentOfOtherBlocks`, both checkers); at real values it loses the reserve share and everything above `kf`. Recycling is a way for a miner to take its own shielded value out through the coinbase at up to `kf` a block outside `G` (maturing `M` blocks): it takes nothing from anyone (argued; no finding).

### Question (b): the wallet's wait

- **No re-spend.** A re-made transfer spends the same notes, so `nf_1` is the same and consensus applies at most one version (`NoDoubleSpend` in every 0.4.1 configuration). The wallet re-makes only when every version it made is dropped on the chain it follows. Text point: §8.4 says "its transfer"; after a reorganisation and its reversal a wallet can hold several versions (`T1` valid again on the old branch, `T2` dropped), and the rule should read "every transfer it made for the payment" so that it does not re-make while an earlier version is still valid (harmless for safety, since one nullifier, but it spends proofs).
- **The wait ends** when the chain the wallet follows reaches the anchor height; that chain was at or above it when the wallet anchored (`h_a = tip − AMD`), so the wait follows a reorganisation that shortened it (at most `REORG_DEPTH_MAX` blocks) and lasts until the chain regrows. It lasts for ever only if that chain stops growing below `h_a`: a stalled or eclipsed node, on which no payment can be made anyway. Wallet guidance (not consensus): treat a tip that does not advance as a node fault and follow another node.
- **A-3 (new, low): a valid transfer can be in no mempool while the 0.4.1 wallet waits.** Provenance: Original (the Ycash developers, 2026), `models/anchor.py` (`anchor/0.4.1 wallet rule`), `tla/Anchor.tla`. Trace (`Wa` 2): the wallet makes `T1` at anchor 1 with tip 2; block 3 is mined without it and the node evicts `T1` as expired (the next block, 4, is above `1 + 2`); block 3 is disconnected: `T1` is valid again for block 3, its anchor block is unchanged, it is not expired, so 0.4.1's wallet waits; no mempool holds it. The same happens when a disconnect evicts it under the mempool rule and the same block is reconnected (a reorganisation and its reversal). The payment is delayed until the anchor expires again (at most `ANCHOR_WINDOW` blocks), never lost; 0.4's mempool reading would have re-made it at once. Fix (text, §8.4 wallet rule, after "while the chain it follows has no block at the anchor height it waits"): "While it waits on a transfer that is valid for the next block and that its node's mempool does not hold, it submits that transfer again." Checked clean (57,266 states with the mempool rule, 155,052 without it, both checkers).

### Question (c): the switch per release, and a release that does not follow the rule

- **R-1 (new, medium): SPEC-162's release rule is assumed, and without it a claim against a retired system pauses or freezes the pool.** Provenance: Original (the Ycash developers, 2026), `models/pauseswitch.py` (`ReleaseRule`), `tla/ReleaseRule.tla`. If a release clears system A's record without changing A's transport or `BRANCH_ID`: (1) every claim the attacker computed before it and anchored after it fires after it, one pause per epoch for work done once (trace: claims anchored at 0 and 2; the first fires at block 1, the release at 2, the second fires at 3: `NoStaleClaimAccepted`, two pauses for the work of the first epoch); (2) a claim already fired is public and anyone may submit it again while its anchor is valid, which needs the release within `ANCHOR_WINDOW` of the firing; (3) with a genuine system B claim standing, a stale A claim freezes the pool (trace: A fires at 1, release at 2, at block 2 a genuine B claim and a replay of the A claim: FREEZE, `NoFreezeFromStaleClaim`): frozen mode on the strength of a break the release had retired. Each accepted claim is also paid from the canary reserve again (argued; the bounty is not modelled here). The per-release count (one pause per system per epoch) holds either way; what fails is the cost (a pause per release for no new work) and the meaning of a freeze.
- **The specification should enforce it, not assume it,** and can at no cost: a canary claim's transfer hash covers `BRANCH_ID` (§7.3), so it suffices that a record is cleared only by a network upgrade and that every network upgrade has a new `BRANCH_ID` (as Zcash's network upgrades do; from memory, not re-read). Text fix (§13.2.1, replacing the MUST): "A system's canary record is cleared only at the activation height of a network upgrade, and each network upgrade has a `BRANCH_ID` that no earlier one used; a claim computed before the upgrade is therefore invalid after it (§7.3)." Checked clean as rule "follow" (claims bound to their epoch; 1,732 and 2,849 states). A node rule bounding the claim's anchor height below by the height of the last clear does **not** suffice: a held claim can carry an anchor height after the release (`anchorfloor`, all three properties fail). Changing only the system's transport also suffices for that system, but cannot be checked by a node, so the `BRANCH_ID` form is the enforceable one.

### Question (d) and V-3: vector agreement at 0.4.1

**Provenance:** Original (the Ycash developers, 2026), `models/vectors.py`, `tla/Vectors.tla`. All 132 vectors agree field by field in both checkers: the 88 `safety.json` vectors of the 0.3.4, 0.4 and 0.4.1 kinds (0.4.1: `fee-outflow` ×6 with `kf_block`, `fee-outflow-window` ×5 under both rules, `fee-budget` ×3 with the binding loads checked as `income(n) ≤ kf < income(n + 1)`, `fee-outflow-trace` ×3 including the per-block trace, `fee-budget-trace` ×4, `pause-canary-trace` ×6, and the `extraction-bound` and `extraction-trace` fee terms at 250), the 12 `anchor.json` 0.4.1 vectors (`forgery-window` ×6, `forgery-window-trace` ×1 replayed in `Withhold`, `wallet-dropped` ×5) and the 32 `bundle_rules.json` vectors. A one-field mutation of each new kind is caught by both. No disagreement, so no finding against either side. Two notes: (1) the `wallet-dropped` vector `on-chain` has `on_chain` true with a chain block hash at the anchor height different from the committed one, a state consensus cannot reach (a transfer is on a chain only with its anchor block, §8.4); the verdict is right either way, but the vector should carry the committed hash; (2) add a `wallet-dropped` vector for A-3's divergence (not on the chain, anchor block unchanged, not expired, mempool without it: `dropped` false, `dropped_by_mempool_reading` true).

### Modelled versus assumed (0.4.1)

**Modelled:** the per-block budget at 250 against the forger (miner or host, reorganisations) and against honest miners with uneven load and recycling; the 0.4.1 wallet rule with its wait, with and without a node mempool rule; held and replayed canary claims across releases under three release rules; every 0.4.1 vector kind. **Not modelled:** the bounty paid on a stale claim (argued); the miners' signal in `ReleaseRule` (P-2 is closed separately); probabilities; a rising cap in `Fees04`.

### `make check` at 0.4.1 (run 2026-11-19)

Full `make check` (both checkers, `nice -n 10`, TLC 3 workers, `-Xmx3g`): exit 0. Python: every configuration and functional check `ok`, `ALL OK` (the 0.4.1 models and `feeoptions` included). TLC: 117 configurations, `TLC ALL OK` (state counts equal to Python's wherever both explore to the end); Horizon sweep 504 sampled points, 0 disagreements; Vectors 132 of 132, no disagreement. Log: `target/logs/make-check-0.4.1.log` (not committed).

## Re-check at yugen-spec 0.4.2 (tag `spec-0.4.2`, `51ab111`)

0.4.2 applies R-1, A-3, question (a)'s per-block wording, V-3 and the lead architect's ruling on fee option (v) (SPEC-163 to SPEC-169). The specification went beyond our text in five places, none model-checked there: the excess as the block's last step on `G` and in the maturity-doubling trigger (SPEC-167), the re-arm reading of "accepted before" with the mempool, undo and recursion statements (SPEC-163), the reserve re-arm (SPEC-164), and the `wallet-remake` vectors. Each was modelled here. New: `models/feeexcess.py` (`FeeQueue`, `FeeForger`), `models/upgrade.py` (`Upgrade`), the 0.4.2 kinds in `models/vectors.py`; second encodings `tla/FeeQueue.tla`, `tla/FeeForger.tla`, `tla/Upgrade.tla`, `tla/Vectors.tla`. The 0.4.1 wallet configurations with the A-3 fix are renamed "0.4.2 wallet rule": §8.4 at 0.4.2 is that rule word for word.

**Provenance.** Every result below is **Original (the Ycash developers, 2026)**, found or checked by the model named with it; sources consulted before so labelling: yugen-spec 0.4.2 (`yugen-protocol.md` §7.2, §8.4, §13.2.1, §13.2.2, §13.3.1 to §13.3.5, §13.3.7; `decisions.md` SPEC-162 to SPEC-169; `CHANGELOG.md` 0.4.2; `vectors/safety.json`, `vectors/anchor.json`; `yugen-ref` `safety.rs` `CanaryUpgrades`, `fee_outflow`; `spec/check_vectors.py`), the earlier sections of this file, and the titles and abstracts of the lead architect's reference collection (none treats fee excess, maturity triggers, canary re-arming or upgrade funding; no paper is cited). The rules checked are the specification author's. **Draft for refereeing:** the points marked "argued" are not machine-checked.

| Model | Configuration | Python states | TLC states | Verdict |
|---|---|---:|---:|---|
| FeeQueue | 0.4.2: excess, honest load and any miner's own fees, a pause, two honest withdrawals | 33,779 | 33,779 | both: HonestDelayBounded holds; MaturityDoubledOnlyByWithdrawals fails (M-1) |
| FeeQueue | 0.4.2 with a queue stuffer's entry ahead | 37,112 | 37,112 | both: delay bounded per entry ahead; M-1 again |
| FeeQueue | M-1 fix (trigger reads withdrawals only) | 23,944 | 23,944 | both clean |
| FeeForger | 0.4.2, forger as miner, own fees, pause, freeze, trigger reading the excess | 426,484 | 426,484 | both clean (stated bound, `K + Kf` a window touched) |
| FeeForger | trigger reading withdrawals only | 451,008 | 451,008 | both clean |
| Upgrade | SPEC-163/164: A replaced at the activation, reorganisations of depth 2 across it | 464 | 464 | both clean |
| Upgrade | the same with a genuine B claim | 2,288 | 2,288 | both clean |
| Upgrade | an upgrade that clears no record, A kept and still broken | 3,764 | 3,764 | both clean |
| Upgrade | two upgrades, every replacement of A broken, B claim | 13,036 | 13,036 | both clean (no drain, no inflation) |
| Upgrade | record cleared without a new identifier (R-1 at 0.4.1) | 16,056 | (stops) | both: NoStaleClaimAccepted, NoFreezeFromStaleClaim |
| Upgrade | undo record without the clear and re-arm | 746 | (stops) | both: UndoExact, ReserveCoversUnfired, FundingOnlyShortfall |
| Upgrade | confirmed bounty claims paid before the re-arm | 464 | (stops) | both: FundingOnlyShortfall |
| Anchor | 0.4.2 wallet rule, with and without the node's mempool rule | 57,266 / 155,052 | 57,266 / 155,052 | both clean (NoDoubleSpend, WalletCanAct) |
| Vectors | `safety.json` 0.4.2 (119 of the 0.3.4 to 0.4.2 kinds), `anchor.json` 0.4.2 (18), `bundle_rules.json` (32) | 169 vectors | 169 vectors | every field agrees in both |

Units of `FeeQueue` and `FeeForger`: `K` 8, `Ks` 2, `kf` 1, `af` 2 (`floor(floor(8 × 500 / 1000) / 2)`), windows of 2 blocks, `τ` 1, `MATURITY_DOUBLE_PERMILLE` 50 against `B`; a full window's excess is `K / 2`, 62.5 permille of the cap, exactly the ratio at the provisional values. Maturity counts unpaused blocks; the queue is served at a window's first unpaused block.

### Item 1: option (v) as written (SPEC-167)

- **The forger's bound: holds, per window and across a pause** (`FeeForger`, both checkers, both trigger readings). With the excess as the block's last step, a window's withdrawals and excesses stay within `K` and the base within `Kf`; paused blocks pay nothing and stop the maturity clock, and the bound sums over windows touched, so a pause only adds slack. `E''` is counted in unpaused blocks in the model, as §13.3.5 implies ("maturity counts unpaused blocks only").
- **The fee-recycling miner: unchanged**, as `FeeLoad` and `Fees04 gcap` showed: a block's pay depends on its own fee income and on `K − G`, and a miner's own fees return at most `kf + af` less the reserve share (argued from the rule; `FeeForger`'s miner is the recycler's worst case for the bound).
- **No acceleration through the trigger.** Counting the excess can only raise the trailing gross outflow, so it can only double `M`, never shorten it; `K`, `Ks` and the cap depend on the height alone (§13.3.6). Measured: the forger's largest extraction over the model's horizon is 15 with the excess in the trigger, 18 with withdrawals only, 11 if it pays no fees (all within the bound). Paying fees to itself does not mature anything faster; it slows the forger's own maturing outputs. **What it does do is double honest maturity: finding M-1.**
- **Honest withdrawal queueing: delayed, never starved.** `G` only grows within a window and the queue is served before any transaction or excess at a window's first unpaused block, where `G = 0` and every entry has `a ≤ K`; so the head is served in every window that has an unpaused block, and the excess never takes room from the queue (with a backlog the queue fills `G` first and the excess shrinks). `HonestDelayBounded`: an honest withdrawal applied with `n` entries before it is spendable within `Wn (n + 1) + 2M` unpaused blocks of its application; attained at `n = 0` (4 in units). The excess alone, with no other withdrawal in the window, queues one withdrawal of 7 for 1 block and doubles its maturity (delay 3 in units; 1 under 0.4.1's rule, 2 with M-1's fix).
- **Worst-case honest exit delay under (v), at the provisional values** (argued from the model's bound, unpaused blocks from the withdrawal's block to its spendable outputs): a withdrawal queued by the excess alone waits at most `OUTFLOW_WINDOW − 1` = 1,151 blocks for the next window, then matures `2 × EXIT_MATURITY` = 2,304: **3,455 unpaused blocks** (0.4.1, the same withdrawal: 1,152). Only a withdrawal above `K − j × af` in block `j` can be queued by the excess, i.e. above about 1,312.5 YEC at `RATCHET_C0` (half of `K`, since a window's excess is at most `K / 2`); smaller ones are applied and only their maturity doubles (2,304 against 1,152). Each entry ahead in the queue adds at most one window (1,152). Paused blocks add their number, and miners can renew pauses (as before 0.4.2).

### M-1 (new, low): the fee excess alone keeps `M` doubled under sustained honest load, at every cap

Provenance: Original (the Ycash developers, 2026), `models/feeexcess.py` `FeeQueue`, `tla/FeeQueue.tla`. A window's excess at full load is `K / 2 = cap / 16`, 62.5 permille of the cap, and the trigger fires above 50 permille of `B ≤ cap`; so under sustained load the excess alone doubles every maturing honest output (and every coinbase's fee income). At `RATCHET_C0` (and at every cap, the ratio being fixed): from 1,512 bundled transfers a block at `BASE_FEE` (34.8 % of §16.2's 4,345) with a full pool, 1,047 (24.1 %) with half, 814 (18.7 %) with a quarter. A miner can do the same with its own fees at the cost of the reserve share (2 %) and the use of its notes. Trace (units, `B` 60): block 0 paused; block 1 an honest withdrawal of 1 (immediate) and fee income 3 (base 1, excess 2, `G` 3); block 2 an honest withdrawal of 7: trailing outflow 1 + 2 = 3 > 56 × 50 / 1000, so it matures in `2M`, while its withdrawals alone (1) are below the trigger. It is a delay, not a loss, and SPEC-167 chose the reading on purpose ("the maturity trigger's reading", new there); what the decision does not state is its cost. Fix, one of (the lead architect's choice):
- (a) **state the cost** (§13.3.5 "Maturity", and SPEC-167's "Known cost"): "Under sustained fee load the fee excess alone exceeds `MATURITY_DOUBLE_PERMILLE` of `B` (a window's excess is up to 62.5 permille of the cap), so maturing outputs then take `2 × EXIT_MATURITY`: from about 35 % of §16.2's capacity with a full pool, less with a smaller one." Keeps the slower forger (15 against 18 in the model's horizon).
- (b) **exclude the excess from the trigger** (§13.3.5 "Maturity"): "... when, at the output's creation, the gross outflow of the trailing `OUTFLOW_WINDOW` blocks, **less the fee excess counted to `G` in them**, exceeds ...". Checked clean (`FeeQueue` fix, `FeeForger` withdrawals-only); the stated bound does not use the doubling and holds either way; a forger's own withdrawals still trigger it.

### M-2 (new, low, text): the trigger's window and a queued output's creation are not pinned down

§13.3.5 reads the trailing outflow "at the output's creation" over "the trailing `OUTFLOW_WINDOW` blocks". It does not say whether the output's own block counts (and if so up to which transaction), and since 0.4.2 the excess is the block's last step, after every output of the block, coinbase included; nor whether a queued withdrawal's output is "created" when queued or when served (its maturity starts at serving). Two nodes reading these differently disagree on a spend height, i.e. fork. `yugen-ref`'s `maturity_blocks(trailing_gross, pool_balance)` leaves both to the caller. Fix (text, §13.3.5 "Maturity"): "the gross outflow counted to `G` in the `OUTFLOW_WINDOW` blocks before the output's block (fee excess included per SPEC-167; the output's own block not included), and `B` at the start of that block; a served queue entry's output is created when it is served." The models use exactly this reading. Add a `maturity` vector at a window boundary with the excess.

### Item 2: R-1 with the re-arm (SPEC-163): closed

`Upgrade` (both checkers): with the identifier in effect at the block's height, no claim computed under an earlier identifier is accepted (held from before, with an anchor before or after the activation, or a replay of a fired one), no freeze rests on one, at most one A claim per stretch, across reorganisations of depth 2 that disconnect and replace the activation block (the record, the "accepted since" state, `unfired` and `Rc` restored exactly: `UndoExact`, the node's state equal to a replay of its chain). An upgrade that clears no record still kills held claims; a claim computed under the new identifier before the activation is accepted after it only when the upgrade kept the system (clean with A kept and still broken: one more pause, a true report). Without item 5 (the clear in the undo record) the state diverges from the chain after a reorganisation across the activation, and the reserve falls below `unfired × BOUNTY_AT_CLAIM`. The mempool statements (item 4) are argued: a node re-checks every entry for the next block, and the identifier is a function of the next block's height, so dropping and restoring by identifier is that re-check. The recursion records follow the same rule and are not modelled separately (argued: §13.2.2's `m` covers `BRANCH_ID` as the transfer hash does).

### Item 3: the reserve re-arm (SPEC-164): closed, with a text point

`Upgrade`: `Rc ≥ unfired × BOUNTY_AT_CLAIM` at every block, `unfired ≤ 2` of the modelled canaries, conservation `Rc + paid at claims + deferred paid = INIT + reserve shares + funding`, each activation funds exactly `max(0, re-armed × BOUNTY_AT_CLAIM − free part)`, and across any sequence of upgrades (two modelled, an attacker breaking every replacement) the funding never exceeds what claims took at their transactions (`FundingWithinClaimsPaid`): no drain beyond `BOUNTY_AT_CLAIM` per re-armed canary per upgrade, no inflation. The order matters: paying the confirmed bounty claims before the re-arm makes the new funding pay them (`FundingOnlyShortfall` fails).
- **R-2 (new, low, text).** §13.3.4's conservation statement still reads "changes only by burns (exit commit fees) and by coinbase subsidy, exactly from activation"; since SPEC-164 a later upgrade's activation funding adds to `Rc`. Fix (§13.3.4, "Conservation"): "... by coinbase subsidy, and by the activation funding of each network upgrade (Yugen's: `B = CANARY_VALUE`, `Rc` and the canary-root output; a later upgrade's: at most `BOUNTY_AT_CLAIM` for each canary it re-arms, SPEC-164)."

### Item 4: A-3 wording and the `wallet-remake` vectors: closed

§8.4 at 0.4.2 is the rule `Anchor` checks as "0.4.2 wallet rule": `NoDoubleSpend` (every version spends the same `nf_1`, so at most one is ever on a chain, under reorganisations of depth 2 and their reversals) and `WalletCanAct` clean with and without the node's mempool rule. The four `wallet-remake` vectors agree in both checkers. **A-4 (informational, argued, text):** "every transfer it made for that payment" can be read as the several transfers of a payment that needs more than one (two inputs a transfer); read so, one transfer on the chain would forbid re-making another that was dropped, and the dropped part would never be paid. Fix (§8.4): "only when every version of the transfer is dropped (every transfer it made spending the same `nf_1`); a payment carried by several transfers is judged transfer by transfer."

### Item 5 and V-4: vector agreement at 0.4.2

All 169 vectors agree field by field in both checkers (119 `safety.json` vectors of the 0.3.4 to 0.4.2 kinds, among them `fee-outflow` ×10, `fee-outflow-window` ×5 under 0.4.2, 0.4.1 and 0.4, `fee-budget` ×3 with the paid-in-full loads checked as `income(n) ≤ kf + af < income(n + 1)`, `fee-fill` ×3, `fee-excess-trace` ×2, `canary-release-trace` ×15, `system-canaries` ×6, `canary-reserve-rearm` ×1; 18 `anchor.json` vectors with `resubmit` and `wallet-remake` ×4; 32 `bundle_rules.json`). A one-field mutation of each new kind is caught by both checkers. **V-4 (new, low, vectors):** the `canary-release-trace` rule `"anchor-height-floor"` changes the identifier at the upgrade as well (`yugen-ref` `CanaryUpgrades::upgrade` changes `branch` unless the rule is `Unenforced`), so its five traces equal 0.4.2's and show the floor as if it worked; under the floor alone (option (b) of SPEC-163, the models' `anchorfloor`) the stale claims fire: `models-r1-held-claims` Pause at block 3, `held-claim-future-anchor-freeze` FREEZE at block 3, `upgrade-without-clear-kills-held-claims` Pause and FREEZE. Fix: in `CanaryUpgrades::upgrade` change `branch` only under `ReleaseRule::Branch` (and in `check_vectors.py` likewise), regenerate those five traces; or rename the rule `"branch-and-anchor-floor"` and add the floor-alone traces. The models' checker carries both readings (`vectors.release_trace`, `floor_alone`).

### Modelled versus assumed (0.4.2)

**Modelled:** option (v) with the excess last on `G`, honest load, any miner's own fees, queue service, pauses, the maturity trigger in both readings, the forger as miner across pauses and a freeze; canary records, identifiers, claims (held, replayed, computed early under the new identifier), the reserve, its funding and deferred payments across one and two upgrades and reorganisations across the activation; the 0.4.2 wallet rule; every 0.4.2 vector kind. **Not modelled:** the mempool (argued), the recursion records (argued), bounty payments after the activation block, a rising cap in `FeeForger`, deposits (which can keep `M` from doubling), probabilities.

### `make check` at 0.4.2 (run 2026-11-19)

Full `make check` (both checkers, `nice -n 10`, TLC 3 workers): exit 0. Python: every configuration and functional check `ok`, `ALL OK` (`feeexcess` and `upgrade` included). TLC: 130 configurations, `TLC ALL OK` (state counts equal to Python's wherever both explore to the end); Horizon sweep 504 points, 0 disagreements; Vectors 169 of 169, no disagreement. Log: `target/logs/make-check-0.4.2.log` (not committed).

## Re-check at yugen-spec 0.4.3 (tag `spec-0.4.3`, `5f577cc`)

0.4.3 applies M-1 (SPEC-170), M-2 (SPEC-171), R-2 (SPEC-172), A-4 (SPEC-173) and V-4 (SPEC-174). Checked here: the 0.4.3 trigger in the models, the specification author's exit-delay figures (SPEC-170, §13.3.5's table, not model-checked there), the reading of `B`, and the new vectors. Changed: `models/feeexcess.py` (trigger `"0.4.3"`: the blocks before less the excess, `B` at the start of the block; `classified_delays`), `models/vectors.py` (`maturity_trigger`, `wallet_remake_transfers`; the floor rule keeps the identifier), `tla/FeeQueue.tla` (`Maturity(t, Bs)`), `tla/Vectors.tla` and `tla/vectors_tla.py` (`BadMT`, `BadWRT`, `BadCRT` under the floor alone), new configurations `FeeQueue_043.cfg`, `FeeQueue_043stuff.cfg`, `FeeForger_043.cfg`.

**Provenance.** Every result below is **Original (the Ycash developers, 2026)**, checked by the model named with it; sources consulted: yugen-spec 0.4.3 (`yugen-protocol.md` §13.3.5 "Maturity", "Queue", "Honest exit delay under the fee rule"; `decisions.md` SPEC-167 amended, SPEC-170 to SPEC-175; `CHANGELOG.md` 0.4.3; `vectors/safety.json`, `vectors/anchor.json`), the earlier sections of this file. No paper is used. Items marked "argued" are not machine-checked.

| Model | Configuration | Python states | TLC states | Verdict |
|---|---|---:|---:|---|
| FeeQueue | 0.4.3: trigger less the excess over `h − Wn .. h − 1`, `B` at the block's start; excess, honest load, any miner's own fees, a pause, two honest withdrawals | 23,944 | 23,944 | both clean (HonestDelayBounded, MaturityDoubledOnlyByWithdrawals) |
| FeeQueue | 0.4.3 with a queue stuffer's entry ahead | 28,470 | 28,470 | both clean |
| FeeForger | 0.4.3 (forger as miner, own fees, pause, freeze) | 451,008 | 451,008 | both clean (stated bound; `K + Kf` a window touched) |
| Vectors | `safety.json` 0.4.3 (123 of the 0.3.4 to 0.4.3 kinds), `anchor.json` 0.4.3 (22), `bundle_rules.json` (32) | 177 vectors | 177 vectors | every field agrees in both |

### Item 1: the 0.4.3 trigger in the models: closed

- **The forger's bound holds, per window and across a pause** (`FeeForger` "0.4.3", both checkers): 451,008 states, `ExtractionWithinStatedBound` and `ExtractionWithinWindowCaps` clean. The model's `B` is constant (the forger's model debits nothing from it), so the start-of-block reading equals the withdrawals-only configuration checked at 0.4.2; the bound counts `M` undoubled and does not depend on the trigger.
- **The fee-recycling miner: unchanged** (argued as at 0.4.2): a block's pay depends on its own fee income and on `K − G`, neither of which the trigger reads; with the excess out of the trigger, a miner's own fees can no longer double anyone's maturity, its own included. The forger's largest extraction over the model's horizon is 18 (as with withdrawals only at 0.4.2; 15 when the excess was read), within the bound.
- **`MaturityDoubledOnlyByWithdrawals` now holds** in both `FeeQueue` configurations (it failed at 0.4.2: M-1 closed).

### Item 2: the exit-delay figures: confirmed

`classified_delays` (Python, every reachable state; units `Wn` 2, `M` 1) gives the largest delay of an honest withdrawal by (queued, doubled, entries ahead):

| Case (units) | 0.4.2 | 0.4.3 | Scaled at 0.4.3 |
|---|---:|---:|---:|
| one withdrawal of 7 among fee load only, queued by the excess | 2 undoubled, **3** doubled | **2**, never doubled | `Wn − 1 + M` = 1,151 + 1,152 = **2,303** |
| one withdrawal of 2 among fee load only, never queued | 1, **2** doubled | **1** | 1,152 |
| two honest withdrawals, queued and doubled, `n = 0` | 4 | 4 | `Wn + 2M` = **3,456** |

- **2,303 for a withdrawal queued by the excess alone: confirmed** (model). The excess is the block's last step, so it queues only from a window's second block, and the head is served at the next window's first unpaused block: at most `Wn − 1` blocks of waiting, then `M`.
- **1,152 for one the excess does not queue: confirmed** (model), with the trailing withdrawals at or below the trigger.
- **3,455 when the trailing withdrawals themselves exceed the trigger: confirmed** (argued from the same wait, `Wn − 1 + 2M`; the units are too coarse for the excess and a triggering withdrawal load to queue the same withdrawal together). The model's 4 at `n = 0` is a withdrawal queued at a window's first block by entries served there, not by the excess: the bound's case.
- **The bound `W(n + 1) + 2M`, 3,456 at `n = 0`: holds and is attained** (`HonestDelayBounded`, both checkers; largest 4 at `n = 0`, 5 at `n = 1`).
- **§13.3.5's table, 0.4.3 column (2,303; 1,152; 3,455): correct as printed**; the 0.4.1 and 0.4.2 columns agree with the models' 0.4.2 runs (3 = 3,455 and 2 = 2,304 in units). Paused blocks add their number, as the text says.

### Item 3: "B at the start of the block": matches now, with a model correction

The 0.4.2 `FeeQueue` read `B` at the output's creation, i.e. after any earlier withdrawal of the same block (the stuffer's 7 in the stuffer configuration); M-2's proposed text said "at the start of that block", so the 0.4.2 model and our own text differed in that one configuration. The 0.4.3 configurations read `B` at the start of the block (Python `maturity(t, Bs)` with `Bs = s.B`, TLA+ `Maturity(t, Bs)`), the reading of §13.3.5 and of the `maturity-trigger` vectors (`b_start`: `b0` less every debit of the blocks before `h`). Queue service does not change `B` (debited at queueing), so a served entry reads the same value either way. The 0.4.2 verdicts are unaffected (M-1's trace has one withdrawal a block). No specification change.

### Item 4: vectors at 0.4.3: closed

All 177 vectors agree field by field in both checkers: `maturity-trigger` ×4 (every output's `b_start`, `trigger`, `blocks`, the `_0_4_2` and `_own_block` readings, and for the served entry the `_if_created_when_queued` reading, recomputed from the runs), `wallet-remake-transfers` ×4 (remake judged per `nf_1`, with the payment-wide reading beside it), and the five floor-alone `canary-release-trace` vectors (identifier kept; `models-r1-held-claims` pauses at block 3, `held-claim-future-anchor-freeze` freezes, `upgrade-without-clear-kills-held-claims` pauses and freezes; equal to the models' `floor_alone` traces of V-4). Mutations: 85 of 85 one-field mutations of the new kinds caught by the Python checker (every output field of `maturity-trigger`, both fields of `wallet-remake-transfers`, every step result of the floor traces); three mutations, one per new kind, caught by TLC. The Python vector checker had dropped differences in fields not at the top level unless named `steps`; it now reports `outputs` too (found by the mutation run, before any result was recorded).

### New findings at 0.4.3

None. R-2 (§13.3.4 conservation text) and A-4 (§8.4) read as proposed; not model-checked beyond the 0.4.2 runs.

### Modelled versus assumed (0.4.3)

As at 0.4.2, with the trigger now read over the blocks before, less the excess, against `B` at the block's start. **Not modelled:** a withdrawal load that triggers the doubling and an excess that queues in the same window (the 3,455 row, argued); a rising cap in `FeeForger`; deposits; the mempool; probabilities.

### `make check` at 0.4.3 (run 2026-11-19)

Full `make check` (both checkers, `nice -n 10`, TLC 3 workers): exit 0. Python: every configuration and functional check `ok`, `ALL OK`. TLC: 132 configurations, `TLC ALL OK` (state counts equal to Python's wherever both explore to the end); Horizon sweep 504 points, 0 disagreements; Vectors 177 of 177, no disagreement. Log: `target/logs/check-0.4.3.log` (not committed).

## Re-check at yugen-spec 0.4.4: sync privacy

Model `models/syncview.py` (registered in `run.py`): the transcript one host sees from one wallet
under §17.8 and SPEC-176 (session, direction, kind, size and symbolic time `block(p) + U_p +
offsets`, `U_p` the fresh 0–60 s delay of item 1). Two transcripts are identical in distribution
exactly when the symbolic forms are equal. Activities enumerated over 3 sync periods: notes received
per period (none, one, two in one group, two groups, a burst of 9 groups), sends by mailbox (0/1),
short-address payments (0/1/3), static addresses held (1/3), restore (yes/no). Rule set `0.4.4`
reads the text where it is definite and the obvious implementation where it is silent (each knob
named in the module); rule set `fixed` applies the wording below. Every pair in a class §17.8 calls
indistinguishable is compared exhaustively (54,000 to 107,500 pairs per class); `sync_queries`
agrees with the 6 `sync-queries` vectors of `host_index.json`.

**What §17.8 claims:** the message sequence to each host is the same whether or not the wallet was
paid, paid more than once, or sent, given its sync schedule. For (d) it claims only that **every
restore looks the same** given the chain length (item 4), **not** that a restore looks like a
normal sync (it cannot: a restore downloads every outgoing table). Model: under `fixed`, restores of
an empty and a 20-payment wallet are identical, and a restore differs from a normal sync, as stated.

**Holds as written:** query counts (always 8 + 2 per host per sync), slice downloads (whole, every
wallet), and the carry-over itself: a burst of 9 path needs, compared against none over the
following syncs, gives identical counts, sizes and times (`fixed`, 6,048 pairs; also at 0.4.4 once
P-1 is removed). The backlog never shows in a later sync's count or timing.

### New findings

**P-1 (medium). Query time depends on payments found in the same sync.** §17.8 does not fix the
order inside a session. A wallet that scans the slices and then queues the needs it just found
sends its DPF keys after opening each found package (ML-KEM decapsulation, `cm_j` recomputation).
Trace (`syncview 0.4.4 a/b`): A not paid, B paid once in period 2; message 52 of sync 2:
A = `dpf-key 584 at block2 + U2`, B = `dpf-key 584 at block2 + U2 + open×1`. Same for a burst
(`open×9`, class e) and for restores (item 4's claim fails). **Fix (§17.8 item 3, add):** "A sync
sends its queries first, at the start of the session, for the needs pending when the session
began; needs found while the sync's downloads are processed wait for the next sync. No message of
a session is sent at a time that depends on what an earlier message of the session returned."

**P-2 (high). Sends are messages outside the pattern.** A send by mailbox posts an entry
(§17.4) and a new address writes a record (§12.3); §17.8 lists neither, and with item 5 only a
SHOULD the post leaves from the wallet's own transport identity. Trace (`c one send by mailbox`):
message 24 of sync 0, A = none, B = `up mailbox-entry 2,238` — a host that is also a mailbox host
sees that the wallet sent. Cover posts cannot hide it (a host accepts an entry only for an applied
transfer, §17.4, so a cover entry is recognisable). **Fix (§17.8 new item 6):** "Mailbox entries,
address-record writes and transfer broadcasts are never sent in a sync session. Each is sent in a
session of its own with fresh transport keys, over an anonymising transport (MUST for these
sessions), at a time drawn uniformly over the `SYNC_PERIOD_BLOCKS` blocks after it is ready,
independently of the sync schedule. A host learns that some wallet posted, not which." Under
`fixed` (posts outside the sync sessions), class c is identical over 107,500 pairs.

**P-3 (medium). Bucket lists scale with the addresses a wallet holds.** §17.8 item 2 downloads
the `PKG_BUCKET_BITS + 1` package buckets and the mailbox bucket per epoch for each address, so
the number of lists is 9 × (addresses) and reveals how many static addresses the wallet watches —
which grows with the requests it issued. Trace (`addresses held`): message 1 of sync 0, A (1
address) = `package-buckets ×9`, B (3 addresses) = `package-buckets ×27`. **Fix (§17.8 item 2):**
"A wallet fetches the bucket lists of exactly `SYNC_ADDR_SLOTS` (4, provisional) addresses per
epoch, its own receiving addresses of the epoch first and cover encapsulation keys drawn afresh
per epoch for the rest; a wallet with more receiving addresses in an epoch rotates them across
epochs or receives on-chain only for the excess." (Restore, item 4: the same fixed count for every
epoch from activation.)

**P-4 (low). A short-address payment goes out on the sync's answer.** Item 3 makes the payment
wait for the next sync with a free address query; sent when the answer arrives, it reaches the
mempool at `block + U + ε`, which links the transfer to the session (trace `c sends vs not`:
message 72, B = `tx transfer at block2 + U2 + eps`). **Fix:** covered by P-2's item 6 (broadcast in
its own session at an independent random time).

**P-5 (low, liveness, stated). The carry-over is unbounded.** With FIFO service and 8 queries a
sync, a wallet whose notes need more than 8 distinct path groups per 16 blocks grows a backlog
without bound (model: 9 new groups a period gives 9, 18, 58 after syncs 1, 10, 50; at 8 it stays 8).
**It is never visible to a host** (10 uploads every sync, timing unchanged). It is visible to the
user (a note waits `ceil((B + 1) / 8)` syncs, i.e. `16 × ceil((B + 1) / 8)` blocks, before it can be
spent) and, through the user, to anyone the user then pays late; a path record of a completed
subtree never goes stale, so no protocol timeout fires (the spend's anchor uses the frontier and
roots downloaded each sync). Address needs alike: a third short-address payment in one period
waits one more sync; a payment to a request with an expiry can miss it, which the payee observes.
**Fix (§17.8 item 3, add):** "Needs are served oldest first; a need waits at most `ceil((B + 1) /
SYNC_PATH_QUERIES)` syncs behind a backlog `B`. A wallet shows a note as pending until its path
arrives and warns before a payment whose expiry falls inside the wait. `SYNC_PATH_QUERIES` is set
(step 1.10) above the distinct path groups per period of the heaviest expected receiving wallet;
the count is network-wide and a wallet never raises it."

**Note (no finding id): sync phase.** Item 1 says "once for every 16 blocks"; if the phase
(`h mod 16`) is per wallet and persistent, it links a wallet's sessions across anonymising
transport. Proposed wording: "at heights `h ≡ 0 (mod SYNC_PERIOD_BLOCKS)`". Not modelled (the
model gives all wallets one phase).

**Not modelled:** host-side timing of answers, network-level linking (item 5 assumed), probabilities
over many wallets (anonymity set size), the path need for a note whose subtree completes after
receipt (the text names only notes received in a complete subtree; assumed it arises once, at
completion, and joins the queue like any other).

**`make check` at 0.4.4 (run 2026-11-19):** exit 0. Python `ALL OK` (syncview included), `TLC ALL OK`, Horizon sweep 504 points 0 disagreements, Vectors 177 of 177. Log: `target/logs/check-0.4.4.log` (not committed).

## Re-check at yugen-spec 0.4.5: slim slice and sync privacy

Against `yugen-spec` `spec-0.4.5` (`228b2f5`), `vectors/host_index.json` 0.4.5. Model
`models/syncview.py`, new part `checks045` (the 0.4.5 session: 8 + 2 + 4 queries first, then slim
slices, `H_slim`, `SYNC_ADDR_SLOTS` bucket lists, roots; the SPEC-186 carry queue). All 23 checks ok.

**Vectors.** `sync-order` 3, `addr-slots` 5, `post-session` 3, `backlog-delay` 4, `slot-queries` 6,
`slot-window` 2, `sync-queries` 6, `slot-flood` 1 (three cases: one genuine credited, two with wrong
`cm` matching and not credited): all agree with the model's reading of §17.8. `backlog-delay` fits
`warn = expiry_in_syncs < wait_syncs`; §17.8 "falls inside the wait" leaves equality open (minor
text point: say "at or before the last sync of the wait" or "before", whichever is meant).

**P-1 to P-5.**
- **P-1 closed** (SPEC-188): queries first, for needs pending at session start; one sync phase. The
  0.4.4 `fixed` rule set is the 0.4.5 text; classes a, b, e and restores identical as before.
- **P-2 open by assumption.** The spec now states it: §17.8 item 6 (posts in own sessions, MUST
  anonymising transport, stated by property) and §18.6 (F) (assumption, loss without it, cost).
- **P-3 closed** (SPEC-190, `addr-slots`).
- **P-4 closed**, under P-2's assumption (broadcasts are item 6 posts).
- **P-5 closed as stated** (SPEC-191): wait formula, expiry warning, no wallet-raised counts.

**Transcript extension (§17.8 owed check).**
- Paid `SYNC_SLOT_QUERIES + 1` = 5 times in one sync vs once: host transcripts identical. Found
  during sync 1, four fetched in sync 2, the fifth in sync 3: the carried payment arrives one sync
  after the others (two after it was found), matching the text's `ceil(n / 4) − 1`.
- Flood (20 matches on one request, flagged at once, `> SLOT_FLOOD_BOUND`): host transcript
  identical to no flood. With 1 to 3 other pending requests their fetch is not delayed; with 4 or
  more, by one extra sync (finding S-3).

**S-1 (medium; active host). Selective failure on slot answers.** SPEC-187 checks "every fetched
slot" and on a mismatch the wallet "reports it and uses the other host"; a cover answer is
discarded. A host that corrupts its share of one slot answer sees a reaction (report, host switch)
only if that query was real, i.e. learns the wallet had a pending request payment. Trace
(`corrupted slot answer, cover answers checked=False`): message 46 of sync 2, paid =
`host-fault-report`, unpaid = `dpf-key`. Repeated over syncs, it also reads off how many of the
four were real. **Fix (§17.1, §17.8 item 3):** "A wallet checks every slot answer, real or cover,
by the same rule: the answer at index `i` must carry the slim entry at `i` of the downloaded slim
layer (`itag`, `trunc_8(H_nonce(nf_1 || j))` from the fetched slot), position `i`, `count = 1`,
zero padding; a failure on any answer is handled identically, and the reaction is sent at a time
that does not depend on which answer failed." With that rule the trace is identical (checked).
The same pattern applies to cover path and address answers (checkable against roots and record
format); the spec should state it for all three.

**S-2 (low). Recovery of dropped matches is a partial restore.** SPEC-186 recovers a match that
leaves the window "by a restore of those slices": downloading the full 60-byte slots of selected
slices is a transcript no other wallet sends, so a host learns the wallet was flooded or
over-backlogged, and a `k` holder colluding with the host links its request to the wallet's
sessions. Cost to the attacker: matches beyond what nine slices of 4 slots a sync can serve, about
`9 × 72 × 4` ≈ 2,600 outputs' fees for one request. **Fix:** recovery only by a full restore
(§17.8 item 4, the same for every wallet), or state the residual in §18.6 (D).

**S-3 (low, text). The flood confines delay to its request only while fewer than 4 other requests
are pending.** The flooded request takes one slot every round; with `R ≥ 4` others the rest share 3
slots a sync, a wait of `ceil(R / 3)` syncs instead of `ceil(R / 4)` (model: one extra sync at
`R` = 4 and 6). §17.8 "a flood through one request delays only that request" and §18.6 (D) "not
another request's" overstate it. **Fix (text):** "a flooded request takes at most one of the
`SYNC_SLOT_QUERIES` slots a sync; other requests wait at most `ceil(R / (SYNC_SLOT_QUERIES − 1))`
syncs."

**No new passive distinguisher found** in: timing of the slot fetch (fixed count, session start,
SPEC-188); the `n_j` check (wallet-local; public data); `H_slim` from the other host (fetched every
sync for every completed slice, whatever the wallet holds). The counterparty-visible spending delay
(referee m-1) is reproduced and stays behavioural (§18.6 (D)).

**Not modelled:** host-side answer timing; the wallet's reaction to a host fault beyond one report
message; probabilities; catch-up syncs after offline periods with slot queries.

## Re-check at yugen-spec 0.4.6: answer checks, flood, recovery

Against `yugen-spec` `spec-0.4.6` (`905eca7`), `vectors/host_index.json` 0.4.6. Model
`models/syncview.py`, new part `checks046` (SPEC-192 reaction rule, `flood_wait`, the address
exception `addr_session`). All checks ok (0.4.4 and 0.4.5 parts unchanged and still ok).

**Vectors.** `answer-checks` 1 (three cases, four slot answers; a pass carries the slim entry's
`itag` and position; one reaction for a corrupted real and a corrupted cover answer),
`answer-reaction` 7, `flood-wait` 5 (each = simulated carry queue = `ceil(R / 3)`),
`flood-recovery` 3 (full restore from activation iff a slice was dropped, 60-byte slots, no slot
query outside the window), `slot-queries` 7, `backlog-delay` 6 (two at `expiry = wait`, no
warning): all agree. The `n_j` hash of a slot pass is the reference's (not recomputed here).

**S-1 closed** (SPEC-192): one reaction for any failing answer of any kind, real or cover; the
0.4.5 slot trace is identical paid vs unpaid. **S-2 closed** (SPEC-193, `flood-recovery`).
**S-3 closed** for the wait (`ceil(R / 3)`, one extra sync at most over `ceil(R / 4)`, R = 1..12),
but see S-6 for the text. **Expiry wording closed** (SPEC-195, `expiry < wait`).

**Address exception (SPEC-192): S-5 (low; active host colluding with a payee).** Modelled: a host
corrupts its share of a real address answer; the XOR keeps the fixed length, passes the format
check, fails §12.3, and is retried silently. Host transcript identical to no corruption and to the
same corruption of a cover query (counts fixed, queries at session start, the re-query's index
hidden by the DPF from one host): the host sees nothing. But the retry delays that payment one
sync per corrupted answer (and, at a full address backlog, every later address need by one), and a
host corrupting persistently blocks it for ever with no fault report and no host switch (trace:
`A` resolves at sync 2 instead of 1 once, never when persistent). The payee sees the delay. A host
that is or colludes with the payee can therefore test "is this session the payer of my short
address": corrupt one slot-position of a session's address answers (or all, in turns over
sessions) and watch whether the payment stalls. Unlike path and slot faults, the wallet never
leaves the host. **Fix options:** (a) make address records checkable without the key (records
under a public root downloaded each sync, like path answers; then the exception goes, SPEC-192's
own reversal condition); (b) bound the silent retry: after a fixed number of failed retries switch
the host pair at the next scheduled rotation, a reaction not tied to the failure in time; (c) at
least state the residual (blocking and delay observable by a colluding payee) in §18.6 and in
§17.8's "learns nothing from the wallet's reaction".

**S-6 (minor, text). SPEC-194's "at most one slot a sync" holds only for `R ≥ 3`.** The carry
queue gives a flooded request one slot per *round* of the turn, and a sync holds
`ceil(4 / (R + 1))` rounds: at `R` = 1 or 2 other requests with several matches each, the flood
takes 2 slots and the others 2, not 3 (`(R, matches each)` = (1, 3), (2, 2), (2, 3)). So §17.8 "the
other requests share `SYNC_SLOT_QUERIES − 1` (3) slots a sync" and §18.6 (D) "takes at most one of
the `SYNC_SLOT_QUERIES` slots a sync while other requests fill the rest" overstate it; the oldest
match's wait `ceil(R / 3)` is correct (each other request's oldest match is in the first round).
**Fix (text):** "takes one slot in each round of the turn, so at most `ceil(4 / (R + 1))` a sync;
the other requests get the rest (at most 3, fewer when `R ≤ 2`), and each one's oldest match
waits at most `ceil(R / (SYNC_SLOT_QUERIES − 1))` syncs."

**Not modelled:** host-pair collusion (the re-query of the same address is then visible); payee
timing noise from item 6 posting; probabilities.

**`make check` (2026-11-19, against spec-0.4.6):** exit 0, 26 min 38 s wall (3,230 s user, run at
3 TLC workers, reniced to 19 midway). Python checker: every model ok, syncview included. TLC: 133
configurations ok ("TLC ALL OK"), horizon sweep 504 points, 0 disagreements, TLC vectors 177 of 177.
Since then `make check` runs at `nice -n 19` and TLC at `-workers 1` (machine load).

## Re-check at yugen-spec 0.4.7: address root, flood rounds

Against `yugen-spec` `spec-0.4.7` (`8ed62a2`), `vectors/host_index.json` 0.4.7. Model
`models/syncview.py`, new part `checks047`: §17.5's tree, locator chain, root and answer check
re-implemented from the text (`acheck`, `atree`, `alocs`, `aroot`), `addr_session047` (every
address answer checked, one reaction), `downloads047`. 0.4.4 to 0.4.6 parts unchanged and ok (the
0.4.6 vector pass accepts `spec_version` 0.4.7; its kinds are byte for byte as at 0.4.6).

**Vectors.** `addr-root` 1 (locs chain, top over four records, root), `addr-answer` 6 (pass,
outcome, retry and reaction recomputed independently), `flood-rounds` 6 (simulated carry queue):
all agree.

**S-5 closed** (SPEC-196). From the vectors: a corrupted real and a corrupted cover answer give
the same reaction (report + switch after the session); the committed invalid record
(`record-invalid`) gives none. Own table: a one-bit flip at every 7th byte of a 3,270-byte entry
fails the root check, as does the right entry at another index. Transcript model: a host corrupting
a real answer and one corrupting a cover answer of the same session see identical transcripts,
reaction included; the only difference is the real need resolving one sync later (cover: no
delay), the residual §18.6 (D) states. Downloads: the locator delta and the two `(aroot_h, n_h)`
are a function of the public table and the wallet's last sync height only (one view over every
holding and need); the last sync height is already visible by §17.8 item 1's per-period repetition.

**S-6 closed** (SPEC-197, `flood-rounds`): flood `ceil(4 / (R + 1))` a round-full sync, others the
rest.

**Address table, new distinguishers: none found.** The index (order of first write) is read
locally from the locator list and sent only inside a DPF key: nothing to one host. The deletion
token keeping its index changes one leaf, appends no locator, so `n_h`, `locs_h` and every
wallet's download are unchanged. `aroot_h`/`n_h` are per pair and per height, equal for every
wallet (a host tailoring the locator list or root to one wallet is caught: `locs_h` is in the root
and both hosts publish it).

**S-7 (minor, text/functional). Catch-up over several missed periods.** `locs_h` chains per
16-block snapshot (`H_alocs(locs_{h−16} || appended)`); a wallet back after `k > 1` periods given
only `n_h` and the delta cannot rebuild `locs_h` (chained ≠ one call over the delta, checked). Item
1 repeats the pattern per missed period, so presumably `n` and `aroot` of each missed boundary
come too; the text of §17.5 / §17.8 item 2 says only `n_h`. **Fix:** state that a catch-up sync
receives `n_{h'}` (and the two roots) for every missed boundary `h'` (36 bytes each from one host,
equal for every wallet with that gap), or define `locs_h` over a whole delta.

**S-8 (low, functional; becomes a privacy fault if implemented literally). Cover index range.**
§17.8 item 3: a cover query is "an index drawn uniformly from the table"; §17.5's check requires
`i < n_h`. At `n_h = 0` (from activation until the first address write) no index passes, so
every sync's two address answers fail and the wallet reports and switches each sync; a cover
drawn from all `2^24` indices fails with probability `1 − n_h / 2^24`. Not a distinguisher between
wallets (all alike), but a fault storm. **Fix:** cover index uniform in `[0, n_h)`, and at
`n_h = 0` either accept index 0 as the empty entry (`i < max(n_h, 1)`) or send no address check
(answers discarded) — the same for every wallet.

**Not modelled:** host-pair collusion; the timing blur of item 6.

**`make check` (2026-11-20, against spec-0.4.7):** exit 0, `nice -n 19`, TLC `-workers 1`. Python
checker: every model ok, syncview included (0.4.7 part: 8 checks). TLC: 132 configurations ok
("TLC ALL OK"), horizon sweep 504 points, 0 disagreements, TLC vectors 177 of 177.

### syncview at spec 0.4.8 (2026-11-20; SPEC-199, SPEC-200; §17.5, §17.8 items 2–3)

`models/syncview.py` `checks048`, against `vectors/host_index.json` at spec-0.4.8 (`b108428`):
`addr-catch-up` 5 of 5, `addr-cover-range` 5 of 5, earlier kinds unchanged.

**S-7 closed** (SPEC-199). The rebuilt per-boundary chain equals the hosts' chain at every boundary
for every gap of 1 to 96 periods (random appends, empty periods included), and differs from one
hash over the delta whenever more than one boundary is missed. A count that differs between the
hosts, falls, or does not account for exactly the downloaded locators is a host fault with the one
reaction of item 3 (all three mutations, every gap: one reaction). The counts are 4 bytes per
boundary per host, a function of the gap and the public table only: the same download for every
wallet with the same gap.

**S-8 closed** (SPEC-200). Cover indices `draw mod n_h` are always `< n_h`: no honest answer fails
(1, 2, 5, 9 records, 200 syncs each). While `n_h = 0` no address query is sent or checked; the
first sync with address queries is the first snapshot with `n_h ≥ 1`, the same height for every
wallet whatever its needs. Draw bias: statistical distance from uniform at most `n / 2^66`,
largest 1.2e-14 for `n < 2^24`, below `2^-40`.

**New findings: none.** The sync-privacy model is closed at 0.4.8.

**`make check` (2026-11-20, against spec-0.4.8):** exit 0, `nice -n 19`, TLC `-workers 1`; every
Python model ok (syncview 0.4.8 part: 8 checks), "TLC ALL OK".
