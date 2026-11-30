# Yugen specification changelog

What changed per version of `yugen-protocol.md`, in the terms a circuit author needs: the
constraints of §11.3 touched, the encodings and hash inputs changed, and the vectors that move.
Every entry is marked:

- **STATEMENT**: changes what C0 to C11 compute or the values of their public inputs. Both
  circuits MUST follow.
- **NODE**: changes node rules only (consensus outside the statement). Circuits are unaffected.
- **WALLET**: changes wallet or signer rules only. Circuits and nodes are unaffected.

Decision numbers refer to `decisions.md`.

## 0.6.0

**Free movement out of the pool, and a flat pool cap on a schedule (§13.3, §7.9, §15.6, §16.2,
§18.1)** (the lead architect's ruling of 2026-11-30 and answers to the five questions of the
free-movement decision record; SPEC-219 to SPEC-221, SPEC-226 to SPEC-233; SPEC-234 from a
node-line review and SPEC-235 from a cross-implementation review). No rule limits, delays
or locks value leaving the pool: a holder moves out of Yugen as freely as out of Sapling. Marks:

*Withdrawn.*

- **NODE / CONSENSUS**: the outflow rules of §13.3.5 (SPEC-226): the window, the gross cap `K`, the
  immediate budget `Ks`, the classification immediate / maturing / queued, exit maturity and its
  doubling, the queue, every output lock, the fee budgets `Kf`, `kf`, `af` and the fee excess. Both
  "above `K`" failures are gone: a leaf withdrawal above `K` (node lines'
  `bad-yugen-withdrawal-above-k`) and rule B6's first clause in a bundle
  (`bad-yugen-bundle-withdrawal-above-k`). A withdrawal of any amount the pool holds is valid and
  its outputs are ordinary outputs. Decisions withdrawn: SPEC-45, SPEC-83, SPEC-96, SPEC-98 to
  SPEC-101, SPEC-128, SPEC-148, SPEC-156, SPEC-158, SPEC-161, SPEC-166, SPEC-167, SPEC-170, SPEC-171.
- **NODE / CONSENSUS**: the value-cap ratchet (SPEC-46), replaced by the schedule below.
- **NODE / CONSENSUS, withdrawn from this release**: canaries and their bounties, the canary
  reserve and its 2 % of fees, the activation funding, the miner-signalled pause, frozen mode,
  settlement and the bundle-only halt (§13.2, §13.3.4, §13.3.7 to §13.3.9, §13.3.11; SPEC-231). The
  flag bits `CANARY`, `CANARY_A`, `CANARY_B` stay reserved and a transfer that sets one is refused;
  `cm*` stays leaf 0 of the note tree with no value behind it, and **`B = 0` at activation** (0.3.4
  to 0.5.5: `CANARY_VALUE`). Decisions withdrawn from the release: SPEC-32, SPEC-41, SPEC-44,
  SPEC-47 to SPEC-49, SPEC-59, SPEC-84 to SPEC-87, SPEC-97, SPEC-102, SPEC-105 to SPEC-107,
  SPEC-127, SPEC-129 to SPEC-131, SPEC-149, SPEC-157, SPEC-162 to SPEC-164, SPEC-172, SPEC-174.
- **NODE / CONSENSUS, deferred**: the hash-only exit (§13.1; SPEC-232). No exit commit, refresh or
  reveal is valid; the registry stays empty; the text and vectors are kept.
- **Not carried**: SPEC-217, SPEC-218 and SPEC-222 to SPEC-225 of the unpublished drafts written
  after 0.5.5 (a release statement over the outflow parameters, activation funding, the miner's
  Yugen income as its own coinbase output with rules CB-3 and CB-4, a fee allowance outside the
  gross cap, a maturity trigger over all outflow). They are withdrawn and are not part of this
  line; the numbers stay unused.

*Kept.*

- The turnstile (`0 ≤ B ≤ MAX_MONEY`, `bad-yugen-turnstile`), the skip rules S1 to S3, rule B7, the
  provers' pay (§13.3.3), the record run with CB-0 and CB-1 (§13.3.12), block weight (§16.2), the
  anchor rules, and every circuit statement, encoding and hash.
- **NODE / CONSENSUS** (from the unpublished drafts, kept): **SPEC-219**, a leaf withdrawal has no
  transparent input and its outputs sum to exactly its value balance (§7.9 rule 1b; its reason
  restated as the exact fee and one shape for leaf and bundled withdrawals, the lock reason being
  gone); **SPEC-220**, a leaf deposit's inputs equal its outputs plus the deposit (§7.9 rule 1c,
  `bad-yugen-leaf-deposit-balance`); **SPEC-221**, a coinbase is never a Yugen transaction
  (§13.3.12 rule CB-2, `bad-yugen-coinbase`).

*Added or restated.*

- **NODE / CONSENSUS**: **the pool cap schedule** (§13.3.6 rewritten; SPEC-227). Each network's
  consensus parameters hold an ordered list of `(height, cap in zatoshi)`: well formed iff
  non-empty, first height 0, heights strictly rising, caps never falling, every cap in
  `[0, MAX_MONEY]`; a node refuses to start otherwise. `cap(h)` is the cap of the last entry at or
  below `h`. Every network at activation: one entry, **1,000,000 YEC**. A leaf deposit that leaves
  `B > cap(h)` makes the block invalid (`bad-yugen-value-cap`, the turnstile checked first); a
  bundled deposit with `B_0 − D − d > cap(h)` is skipped (S3); a withdrawal is never refused or
  skipped by the cap.
- **NODE / CONSENSUS**: **rule DR** (§13.3.2; SPEC-228): the block's running debit `D`, the sum of
  `value_balance + fee` over every leaf transfer and every applied bundled transfer so far, stays in
  `[−MAX_MONEY, MAX_MONEY]`, else `bad-yugen-turnstile`. Implied by the turnstile; stated so that
  every sum stays inside signed 64-bit range whatever the evaluation order, at a cap of
  21,000,000 YEC too.
- **NODE / CONSENSUS**: **the supply identity** (§13.3.2; SPEC-233): total supply = transparent +
  Sprout + Sapling + Orchard + `B` after every block; the fee of a skipped bundled transfer is not
  a block fee and is not subtracted from the pool.
- **NODE / CONSENSUS**: **a bundle is mined once** (§15.6 rule B1b; SPEC-234; found by an
  adversarial node-line review, 2026-11-30, confirmed on a regtest node). With
  `W_once = ANCHOR_WINDOW − 1 = 95`, a block at height `h` is invalid if a bundle transaction's txid
  `t` is that of (a) an earlier transaction of the same block or (b) a transaction in a block of the
  same chain at a height in `[h − 95, h − 1]` (`bad-yugen-bundle-duplicate`; ycashd: DoS 100, a
  verdict). Tested for each bundle in block order before B2 and B6, from txids only; the mempool and
  the template apply it at the next height. Before it, a partly applied bundle could be mined again
  inside its anchor window and apply a deposit it had skipped, with only one implementation's
  spend-dependent BIP 30 rule standing in the way, and `[coinbase, T, T]` was refused by no stated
  rule. 95 blocks are enough: every height at which one bundle is valid lies in `[E − 95, E]`, `E`
  its expiry (B1a, B2), so the window rule is "mined at most once in a chain". A leaf needs no such
  rule: its nullifiers make a second copy invalid (§7.9 rule 3).
- **TEXT** (no new rule; B1b and its 19 `bundle-once` vectors unchanged): **B1b after the
  Merkle-mutation guard, and what B1b gives a wallet** (§15.6 B1b and "Mined once", SPEC-234). B1b's
  verdict is on the block hash only for a transaction list the base chain's Merkle-mutation guard
  passes: a list that repeats its tail has the root of a shorter one (`[cb, X, T, T]` that of the
  possibly valid `[cb, X, T]`, `[cb, T, T, T]` that of `[cb, T, T]`; CVE-2012-2459), ycashd refuses
  it first as `bad-txns-duplicate`, body-replaceable, and another implementation MUST NOT make it a
  verdict on the hash; `[cb, T, T]` is not flagged and is B1b's verdict, safely. Only "invalid" is
  consensus across B1b, BIP 30 and the guard. B1b closes the same-txid route only: a skipped
  bundled deposit can still be applied in a new bundle up to its expiry by its host or anyone who
  holds the signed record (through a merge by a holder of the proofs alone: unverified), so a wallet
  keeps it pending until its expiry or until an input is spent. New vector kind `block-shape`
  (11 vectors) in `bundle_rules.json` (92 → 103); `block.rs` gains `merkle_root_mutated`,
  `merkle_mutated_every_pair` and `block_shape`; checker reverts SPEC-234i to k, mutations M199 to
  M201. Corrected before tagging: ycashd's guard tests every pair `(i, i + 1)`, `i` even, at every
  level (`consensus/merkle.cpp`), not only the last two nodes of an even level; `merkle_root_mutated`
  now computes that test, and the vector `inner-pair-repeated-not-flagged-by-ycashd-b1b-verdict`
  became `inner-pair-repeated-mutated` (invalid, body-replaceable, `bad-txns-duplicate`).
- **NODE** (a statement of ycashd's behaviour, no ycashd consensus change): **S2 and B6's coin rule,
  coin by coin** (§15.6 S2, B6 and the new table "A deposit's coins, one by one", §15.5; SPEC-235;
  found by a cross-implementation review). An output whose script is provably unspendable (first
  byte `OP_RETURN`, or longer than 10,000 bytes) is never a coin, a bundle's record outputs
  included, so a deposit naming it is an S2 skip, not a B6 failure; an immature coinbase coin is a
  skip, as a mature one; a spendable coin that is not P2PKH or `TX_PQPKH` (P2SH, a 10,000-byte
  script) makes an applied deposit's bundle invalid (`bad-yugen-bundle-deposit-coin`), and a deposit
  that S1, S2 or S3 skips never reaches that rule. 10 `connect` vectors (`bundle_rules.json`
  103 → 113); `bundle.rs`: `Utxo` gains `height`, `coinbase`, `deposit_ok`, `TView` gains
  `vout_scripts`, `script_unspendable` and `Invalid::DepositCoin`; before, the reference kept every
  output, did not skip a coinbase coin or a coin of the same block in a bundle, and folded the coin
  rule into `sig_ok`. Checker reverts SPEC-235a to h, mutations M202 to M208.
- **NODE / CONSENSUS**: **fees** (§13.3.3, §13.3.12; SPEC-230): the coinbase claims all applied
  Yugen fees as ordinary fees; no reserve share, no budget; the record run is unscaled
  (`v_s = P_s`); the constraint is `PROVER_PERMILLE + MINER_MIN_PERMILLE ≤ 1000`. CB-3 and CB-4 of
  the drafts are not part of this line.
- **TEXT**: **the safety statement** (§13.3.10 rewritten, §18.1; SPEC-229): what the rules
  guarantee (the pool cannot pay out more than was paid in; the rest of the supply is safe; the
  exposure is bounded by the cap and by what holders deposited) and what they do not (a soundness
  break can drain the whole pool at once, in one block, with no delay, no alarm and no recall;
  there is no pause, freeze or settlement; the only response is a release).
- §13.3.1 holds the schedule and the provers' pay only; §15.6: B0 asks nothing, B1b is new, B6 has no
  above-`K` clause, S2 has no lock clause, S3 reads the schedule, B9's record holds no `G`, `I` or
  queue.
- Circuits are unaffected: no change to C0 to C11, P1 to P9, any hash input or encoding, or the
  bundle statement.

*Operators.*

- **Networks restart.** The rules differ from those of every earlier version (the cap, no
  above-`K` failure, SPEC-219 to SPEC-221, the fees), so a chain made under an earlier version is
  not valid under this one and every devnet and test network that ran one restarts from a new
  chain. No public network has a Yugen activation height, and `BRANCH_ID` is unchanged.
- **A cap raise needs every node upgraded before the raise height.** A later release raises the cap
  by adding one schedule entry, with no new branch ID. A node without the entry rejects the first
  block in which `B` passes the old cap and leaves the chain there; the release that adds an entry
  states the height and this requirement.

*Vectors.*

- `safety.json` (236 → 58, `"0.6.0"`): 224 vectors of 30 kinds removed with their rules (`ratchet`
  23, `outflow-caps` 18, `outflow` 9, `maturity` 4, `maturity-trigger` 4, `pause` 1,
  `pause-canary-trace` 6, `bounty` 32, `bounty-shares` 8, `bounty-incentive` 8,
  `bounty-netting-trace` 5, `funded-note-withdrawal` 5, `funded-note-firing` 8, `canary-reserve` 1,
  `canary-reserve-rearm` 1, `canary-release-trace` 15, `canary-value-masking` 3, `system-canaries`
  6, `extraction-bound` 6, `extraction-trace` 2, `settlement` 10, `over-claim` 5, `incentive-region`
  14, `fee-outflow` 10, `fee-outflow-window` 5, `fee-outflow-trace` 3, `fee-budget` 3,
  `fee-budget-trace` 4, `fee-fill` 3, `fee-excess-trace` 2); `host-fees` `HF-8-budget-binds`
  replaced by `HF-8-run-unscaled`; **new kind `pool-cap`, 46 vectors** (16 schedules, 30 blocks;
  fields in §14).
- `bundle_rules.json` (63 → 92 → 103 → 113, `"0.6.0"`): `connect` 24 → 22 (removed: the queue-locked input, the
  bundle-only halt, paused, frozen; restated: the two withdrawal cases; added: a deposit above the
  cap followed by one that fits, a bad signature behind the cap); new kind `leaf-connect`, 12
  vectors (SPEC-219, SPEC-220); the five `block-sequence` vectors replaced by five for 0.6.0; new
  kind `bundle-once`, 19 vectors (rule B1b, SPEC-234: `h`, `window`, `block`, `chain`, `result`,
  `index`; fields in §14); new kind `block-shape`, 11 vectors (the Merkle-mutation guard before
  B1b, a text correction: `h`, `block`, `merkle_root`, `mutated`, `mutated_every_pair`,
  `same_root_as`, `b1b`, `b1b_index`, `class`, `reason_ycashd`; fields in §14). The environment, pool, verdict and result layouts change (§14).
- `coinbase.json` (19, `"0.6.0"`) and `weight.json` (17 → 16, `"0.6.0"`): the run unscaled, no
  `kf_block`; `zero-scaled-scripts-excluded` removed.
- The other 22 files are unchanged, `canary.json`, `exit.json`, `exit_rules.json` and
  `registry.json` among them (reserved and deferred formats).

*Reference, checkers, models.*

- `yugen-ref`: `safety.rs` loses the ratchet, the outflow classification, maturity, the pause, the
  fee budgets, the bounties, the reserve, the canary state machines, the extraction bound and the
  settlement, and gains `CapSchedule` (well-formedness and lookup), `pool_step` and `pool_block`
  (the turnstile, rule DR, the leaf-deposit rule and S3); `bundle.rs` and `block.rs` hold no window,
  queue, pause, frozen or halt state, and evaluate S3 before the checks that need a deposit's coins,
  as §15.6 orders them (0.5.5's reference checked the signatures first); `block.rs` gains
  `bundle_once` (rule B1b) and `params.rs` `BUNDLE_ONCE_WINDOW` (95).
- `check_vectors.py`, `check_bundle.py` and `models/models/vectors.py` recompute the new vectors
  from the text, each independently; `tools/rule_mutations.py` and `tools/checker_reverts.py` are
  recut (the entries of withdrawn rules removed, entries for the 0.6.0 rules added; B1b: M191 to
  M198 and SPEC-234a to h; the guard before it: M199 to M201 and SPEC-234i to k; S2 and the coin rule, SPEC-235: M202 to M208
  and SPEC-235a to h).
- The formal models of the withdrawn rules are obsolete, and the models of the 0.5.5 pool have not
  been re-cut for 0.6.0 (`models/README.md`): the properties 0.6.0 keeps have not been model-checked
  against its rules.

## 0.5.5

**VB records and the coins a rule module tracks (§15.6 S2, B6, B9; §13.3.2; §15.5; §15.9)** (lead
architect, 2026-11-26; SPEC-215, SPEC-216). Marks:

- **NODE / CONSENSUS**: S2 also skips a deposit whose coin was created in the same block, or that a
  rule module registered on the vault primitive tracks in its state after the block's parent (for
  YED: a token, a vault, an intent or an attestor bond), or that is a coinbase output (K-2). The
  skip is recorded in the undo data's applied mask (B9).
- **NODE / CONSENSUS**: the module's answer is tri-state (tracked, not tracked, unknown), asked once
  per bundle for its eligible deposits; unknown stops the node and is never an invalid verdict. An
  active-chain re-validation takes the module's decisions from the recorded applied mask.
- **NODE / CONSENSUS**: a record output that is a vault primitive act or matches the V or I template
  skeleton (malformed included) makes the bundle invalid, skipped or not (B6).
- **WALLET / HOST**: host rule of §15.9 (confirmed, non-coinbase, untracked deposits; no such outputs).
- Circuits are unaffected. No vector changes value; vectors for a tracked-coin skip, a same-block and
  a coinbase skip and each refused output shape are to follow.

## 0.5.4

**The bundle envelope and exact VB bundle records (§15.1, §15.5, rule B1a)** (lead architect,
2026-11-25; the final specification for beta4). Marks:

- **NODE / CONSENSUS**: rule B1a, the envelope of a bundle: the transaction has no transparent
  input or output of its own (its transparent parts are those of its VB records), no Sprout or
  Sapling part, lock time 0, and expiry height `h_a + ANCHOR_WINDOW`, the rule of §7.9 rule 1a, with
  `h_a` the bundle's anchor height: the height the first (lowest) anchor table entry resolves to.
  With it, and the deposit-input rule below, no relay can change a bundle's transaction identifier
  (§15.1 lists what fixes each byte).
- **NODE / CONSENSUS, encoding**: the VB record of §15.1 made exact (grammar, forms, compact sizes in
  shortest form, value checks per output and per running sum, a zero-value output allowed, an empty
  `vout` for a deposit without change, no `vout` without `VB`, duplicate outpoints within a record
  refused, across records the later one skipped when the earlier one was applied, and the order of
  errors). The encoding is unchanged: every 0.5.3 encoding decodes as before.
- **NODE / CONSENSUS**: §15.5, a deposit input in a bundle spends a P2PKH or `TX_PQPKH` coin and is
  verified with `STRICTENC`, `LOW_S`, `SIGPUSHONLY`, `MINIMALDATA` and `CLEANSTACK` added; any other
  coin deposits by a leaf. A failure makes the bundle invalid (B6). The outputs a bundle creates
  count toward the block's signature-operation limit as transaction outputs would.
- **WALLET / HOST**: a host writes the envelope and checks the deposit-input rule (§15.9).
- Circuits are unaffected: no statement, digest or proof changes. Vectors that move: `bundle.json`
  (version 0.5.4): every `bundle` vector gains `outputs`, `anchor_height` and `expiry_height`; new
  `vb-records-at-the-edges`, six VB `decode-reject` vectors, kinds `deposit-script` and `envelope`
  (bundles and leaves); `bundle_rules.json`: `zero-value-output-is-created`. No existing field
  changes value. Checked by `check_bundle.py` independently of the reference.

## 0.5.3

**A leaf's transaction fields (§7.9 rule 1a) and an explicit kind for the Yugen field (§15.1)**
(lead architect, 2026-11-25; findings M-1 and L-1 of the independent review of the node's Yugen
consensus commit). Marks:

- **NODE / CONSENSUS**: §7.9 rule 1a: the transaction that holds a leaf transfer has no
  transparent input and no transparent output unless flag `VB` is set; with no transparent input
  its lock time is 0 and its expiry height `h_a + ANCHOR_WINDOW`. Closes a malleability gap (a
  relay could add an output or change the lock time of a leaf that no signature covers).
- **NODE / CONSENSUS, encoding**: `bundle_version` `0x00` → `0x80`. A Yugen field whose first byte
  is `0x80` is a bundle; any other is a leaf transfer, whose first byte is `fee_class` (at most 3).
  Replaces the node's structural kind heuristic. No network has activated Yugen.
- **WALLET**: none (the reference wallet already writes lock time 0 and expiry `h_a +
  ANCHOR_WINDOW`).
- Circuits are unaffected: no statement, digest or proof covers byte 0 of a bundle. Vectors that
  move: `bundle.json`, byte 0 of every bundle encoding (`00` → `80`); `version-1` still refused.
  Transfer vectors unchanged.

## 0.5.2

**Leaf limits restated at the revision-9 rows (SPEC-214).** 0.5.1's `LEAF_PROOF_MAX_B` (679,687)
was the calculator's figure at the old 184-query row, below every measured 192-query leaf.
Derivation and the constants other repositories must follow: `note-0.5.2-leaf-limits.md`. Marks:

- **NODE / CONSENSUS**: `LEAF_PROOF_MAX_A` 704,152 → 719,116, `LEAF_PROOF_MAX_B` 679,687 →
  817,736, `LEAF_RESERVE` 1,403,000 → 1,556,000, `LEAF_PROOF_FEE` 140,300 → 155,600, W5 limit
  2,597,000 → 2,444,000. The full 4,096-transfer tree no longer fits a block (3,619 transfers at 40
  payees, 2,499 all fresh).
- **WALLET**: a leaf transfer's fee with `LEAFFEE` rises by 15,300 zatoshi.
- Circuits are unaffected. Vectors that move: `bundle_rules.json` (`leaf-size`, two new measured
  pairs), `bundle.json` and `safety.json` (fees), `weight.json` (W5 limit, capacity). Mutations
  M162, M163 (new), M49 restated.

## 0.5.1

**Pay per proof.** Applies the lead architect's decision of 2026-11-23 ("spec change first"): the
unit of work and pay is one proof of a published node (the miner-prover developers' prover-market design,
private), as SPEC-207 to SPEC-212, and the payee table the lead architect
approved the same day (SPEC-213). Marks:

- **STATEMENT** (bundle circuits; values for both systems, programs for System B only): the `attr`
  cell of every node is `H_node-recs(c_A || c_I1 || c_I2 || c_T)` (identifier `0x8a`, new); BC-6
  (new). Leaf circuits are unaffected. Every bundle statement digest moves, unclaimed trees and the
  recursion canary statement `bstmt_R` included.
- **NODE / CONSENSUS**: the tree encoding (a payee table, a record list of 2-byte indices per record
  node, no `share`; SPEC-213), the provers'
  pay per record with per-proof weights (§13.3.3), the cap on the record run (CB-0, §13.3.12).
- **Informative**: Appendix B (per-proof tasks, one proof a `submitbundlework` call, standby
  payments), the coinbase-room and capacity tables of §16.2.

### What changed

| Section | Change | Decision |
|---|---|---|
| §2 | record slots (3 for 1 or 2 inputs, 4 for 3 or 4); `RECORD_RUN_MAX` 5,460 | SPEC-207, SPEC-211 |
| §3.2 | `0x8a` `node-recs` (fixed, 128 bytes, 32 out); `0x83` `host-rec` is the record cell of a claimed slot | SPEC-208 |
| §13.2.2 | the recursion canary's sub-bundle has three unclaimed records; `bstmt_R` is a new value | SPEC-208 |
| §13.3.1 | `WORK_A` 4/9/13/17, `WORK_BI_S` 35, `WORK_BT_S` 37, `WORK_BI_M` 41, `WORK_BT_M` 41 (all provisional); every weight ≤ 63; `WORK_S`, `WORK_M` retired | SPEC-209 |
| §13.3.3 | pay per record `q`: `u_q = floor(w_q F_n 2^16 / L_n)`, `U_b` over every record of every record node, `pay(q) = floor(POT_b u_q / U_b)`; bounds restated (`u_q` < 2^42, `U_b` < 2^55, `POT_b u_q` < 2^74); record order = nodes in preorder, slots `A`, `I1`, `I2`, `T`; no level weight, no pay for duplicates | SPEC-209, SPEC-210 |
| §13.3.12 | CB-0: at most `RECORD_RUN_MAX` run entries (`RecordsTooMany`) | SPEC-211 |
| §15.2 | a record list per record node, its length fixed by the input count; a merge of one has no list; `share` and the error `Share` gone; `bundle_version` stays `0x00` | SPEC-207 |
| §15.1, §15.2 | **the payee table**: the tree field is `payees || node`; `payees = LE16(P) || P × (script_len || script)`; a record is `LE16(i)` (0 unclaimed, else payee `i`); templates, no duplicate, `P ≤ 5,460`, first-use order, no unused entry (`PayeeCount`, `PayeeDuplicate`, `PayeeIndex`, `PayeeOrder`); a record cell hashes the script bytes, never the index | SPEC-213 |
| §15.3 | record cells, `attr = H_node-recs`; BC-2 and BC-4 take `attr` opaque; **BC-6** binds the proofs of a node proved by several | SPEC-208 |
| §15.4 | record order; who can alter a record (nobody, the issuing node included); when the list is known | SPEC-207, SPEC-208 |
| §16.2 | coinbase room at 40 / 2,005 / 5,460 scripts; worst case 5,460 sigops; "Records and capacity" (computed): room 1,008,089; the full tree 963,924 unclaimed, 967,124 with 40 payees, fits up to 552 distinct `TX_PQPKH` scripts; 2,946 transfers with every record a different script | SPEC-211, SPEC-213 |
| §15.2 | "one such bundle fits a block" restated: unclaimed, or claimed with at most 552 distinct scripts (the core agent's F-2) | SPEC-213 |
| §14 | `safety.json`, `bundle.json`, `bundle_rules.json`, `coinbase.json`, `weight.json`, `hash.json` changed | — |
| Appendix B | per-proof tasks (`a`, `b-internal`, `b-top`), one proof a call, no tip in a task (TP-3), what consensus does not pay | SPEC-210, SPEC-212 |

Retired: `WORK_S`, `WORK_M`, the `share` field, the error `Share`, `host_rec` / `merge_rec` as names
of the `attr` cell, the zero `attr` of an unclaimed merge.

### For the circuit teams

The six cells of a node, `H_bundle-node`, `bundle-list`, `bundle-kids`, `leaf-pi` and every bound of
BC-1 to BC-5 are 0.5.0's. What changes is the **value** of the `attr` cell and, for a system that
proves a node with several proofs, how those proofs fix it.

```
c(script) = 32 zero bytes                                      unclaimed, or a slot the node does not have
          = H_host-rec( Hvar_host-script(script) || LE16(0) )  claimed (0.5.0's value for a claimed record)
attr      = H_node-recs( c_A || c_I1 || c_I2 || c_T )          id 0x8a, body 128 bytes, 132 absorbed, one Keccak-f
```

- **The payee table is not a statement input (SPEC-213).** No circuit reads the table or an index:
  the cells are computed from script bytes, and every `bstmt` of `bundle.json` is the value it had
  with scripts written inline. A prover is given cells (or scripts), never indices.
- **System A** (`yugen-proof-a` `bundle2.rs`): **no program change.** The sub-bundle and merge
  programs keep reading a 32-byte opaque cell and writing it into `attr`; keys and seeds are 0.5.0's.
  What changes is native: the prover's and the verifier's computation of `attr` (the four cells and
  `H_node-recs`), every expected digest in the tests, and the recursion canary statement (`attr` =
  `H_node-recs` of 128 zero bytes for its one-leaf sub-bundle). A merge of one has `attr` =
  `H_node-recs` of 128 zero bytes too (0.5.0: 32 zero bytes). A System A task carries the node's four
  cells; the A prover's own cell is `c_A`.
- **System B** (`yugen-proof-b2` `bvirt.rs`, `bundle.rs`):
  1. **Internal statements carry a record cell.** `internal_statement` and `internal0_statement`
     take a 32-byte witness `c` (4 wires) and commit to it: `E = H_int(OVER_CELLS || LE16(k_I) ||
     cells_1 || cells_2 || c)` and `E = H_int(OVER_LEAVES || LE16(n_I) || lpi_1 || lpi_2 || c)`
     (bodies 177 and 99 bytes: two and one Keccak-f, as before). `c` is free (the node recomputes
     `attr`; a prover that writes zero is unclaimed).
  2. **Top circuits open `attr`.** `top_statement_rec` and `top0_statement` take the two Internal
     cells `c_1`, `c_2` (the values inside the `E` they compare with `slot_e`; `c_2` asserted zero
     when the right half is unoccupied, `k_R = 0`), and two free 32-byte witnesses `c_A`, `c_T`; they
     compute `attr = H_node-recs(c_A || c_1 || c_2 || c_T)` (one framed hash more, one Keccak-f) and
     pass it to `merge_statement_attr` / the sub-bundle digest in place of 0.5.0's `host_rec` witness.
  3. New keys for the four node kinds (internal-0, top-0, internal, top). Measure each with the
     change (C-18); the shared shape must still hold the extra hash.
  4. The split is the consensus slot table: `k ≤ 2` gives proofs `I1`, `T`; `k ≥ 3` gives `I1`, `I2`,
     `T` (`split`: `k_L = min(k, 2)`).
- **Both:** redo `ab-statement-equivalence.md` for the `attr` cell (A: opaque; B: opened in the Top)
  and show both systems state one `bstmt` on `bundle.json` `a-record-per-proof` and
  `one-internal-slot-claimed`; the differing statements `one-slot-another-script`,
  `one-slot-unclaimed`, `a-and-top-exchanged` and `internal-record-on-the-merge` MUST NOT verify
  against the base proof. System B adds a negative test: a Top proof whose `attr` names another cell
  for an Internal proof than that proof states has no satisfying assignment.
- **Weights:** before activation, measure every proof kind and input count on one reference card
  with a floor-class host (8 cores, 32 GB), unloaded, median of ≥ 5, and restate `WORK_A[1..4]`,
  `WORK_BI_S`, `WORK_BT_S`, `WORK_BI_M`, `WORK_BT_M` in units of 0.05 s (each ≤ 63). Today's values:
  B from one GPU with 6 host cores (1.755 / 1.860 / 2.036 / 2.036 s), A from 0.85 s a full job
  scaled linearly in the input count (derived).

### For the node lines (ycash-dd, ycash6, kogany)

- Decode the payee table (`LE16(P)`, `P ≤ 5,460`, entries `script_len || script`, exact templates,
  no duplicate), then the nodes with `LE16` record indices, 3 or 4 a record node by its input count,
  none on a merge of one; keep one counter for first-use order and require every entry used; no
  `share`; resolve each record to its script, then recompute the four cells and `attr` from scripts.
- Pay per record (§13.3.3) with the five weight constants; `P_s` in first-paid order over nodes in
  preorder and slots `A`, `I1`, `I2`, `T`; CB-0 before CB-1 (`bad-cb-records`).
- Templates (Appendix B, not consensus): `getbundletemplate` returns one per-proof task;
  `submitbundlework` takes one proof; the `a` and `b-top` tasks of a node are issued with its whole
  record list once its Internal proofs are verified; no chain tip in a task; an assembler counts
  record bytes, the run and the distinct scripts (cap 5,460) when it sizes a block.

### For the prover market

- Pay is per verified proof in the published tree, by the weights above, at the prover's own script;
  one output a script a block.
- The critical-path multiplier for levels ≥ 3 and the 10 % for speculative losers are **not consensus**
  (SPEC-210): placement and a pool's declared standby payment replace them.
- An Internal task needs only the miner's script. The A and Top tasks of a node share one record
  list: designate both provers when the node's Internal proofs are verified; a reissue of one voids
  the other; duplicates of a Top are (A, Top) pairs.

### Vectors

- `bundle.json` (`"0.5.1"`): every tree gives `records` per node, `nodes_preorder` gives `cells` and
  `attr`; every `bstmt` and node digest changes; new bundles `a-record-per-proof`,
  `one-internal-slot-claimed`; new differing statements `one-slot-another-script`,
  `one-slot-unclaimed`, `a-and-top-exchanged`, `internal-record-on-the-merge`; rejections
  `record-at-0.5.0-layout`, `merge-script-len-1`, `three-inputs-three-records`,
  `two-inputs-four-records`, `one-slot-not-a-template` replace `share-not-zero`,
  `share-not-zero-unclaimed`, `merge-share-not-zero`; `merge-of-one-with-record` is now refused as
  `Arity` (the record index is read as the child). Recursion canary statements
  change. With the payee table (SPEC-213): every `encoding` changes and no `bstmt` does; each bundle
  gives `payees`; `record-at-0.5.0-layout` and `merge-script-len-1` are replaced by
  `payee-index-beyond-the-table`, `payee-table-not-in-first-use-order`, `payee-unused`,
  `payee-twice-in-the-table`, `payee-empty-script`, `payee-count-above-the-maximum`,
  `payee-table-missing`; `tree-shape` encodings start with an empty table.
- `safety.json`: `host-fees` HF-1 to HF-10, a record per proof with its `slot` (HF-1: `POT` 900,000,
  `U` 5,734,399,999,998, two Internal records paid 131,999 against the rational 132,000, residue 5;
  HF-2: pay 25,660 / 61,886 / 52,830 / 55,849 by the weights 17 / 41 / 35 / 37; HF-9: single slots
  claimed; HF-10: the largest density).
- `bundle_rules.json`: records per proof in every result.
- `coinbase.json`: the runs recomputed; new `a-record-per-proof-slot-order`; kind `run-cap` (5,460
  accepted, 5,461 `RecordsTooMany`).
- `weight.json`: sizing at 40 / 2,005 / 5,460 scripts; kind `record-count`; kind `capacity`
  (computed: the figures of §16.2 "Records and capacity").
- `hash.json`: the `node-recs` entry. Every other file is unchanged byte for byte.

### Reference and tools

`yugen-ref`: `bundle::{Node (recs), record_slots, slot_of, rec_cell, node_cells, node_attr,
Node::payees, encode_tree_with}` and the errors `PayeeCount`, `PayeeDuplicate`, `PayeeIndex`,
`PayeeOrder`,
`safety::{bundle_pay per record, CoinbaseError::RecordsTooMany}`, `params::{WORK_A, WORK_BI_S,
WORK_BT_S, WORK_BI_M, WORK_BT_M, WORK_MAX, RECORD_RUN_MAX}`; tests `record_slots_and_cells` (new),
`payee_table_and_reindexing` (new), `provers_pay_hf1`, `payout_templates`,
`coinbase_run_is_the_tail` (102 tests). `check_bundle.py`,
`check_vectors.py`: the record list, the cells, the pay per record, CB-0, the record counts.
`tools/rule_mutations.py`: M130 to M132 restated, M140 to M161 new (161).
`tools/checker_reverts.py`: SPEC-202d, e, g restated, SPEC-207a to c, SPEC-208a to d, SPEC-209a to d,
SPEC-211a, b, SPEC-213a to h (152); a revert that makes the decoder refuse a valid vector counts as detected.

## 0.5.0

**Bundle mining.** Applies the lead architect's decision of 2026-11-20 (the design study, decision record and referee reports, not published)
as SPEC-202 to SPEC-205, and closes task F-2 (SPEC-206). Marks:

- **STATEMENT** (merge circuits only): the merge digest's `attr` cell carries the merge's record
  (`merge_rec`, 32 zero bytes when unclaimed, as at 0.4.9). Leaf circuits and sub-bundle circuits are
  unaffected (a sub-bundle's `host_rec` was already an opaque cell; its formula keeps `LE16(0)`).
- **NODE / CONSENSUS**: the tree encoding (a record on every merge, `share` 0, payout templates, no
  record on a merge of one), the provers' pay (§13.3.3), the coinbase record run (§13.3.12, new), W5's
  coinbase term (§16.2). Consensus outside the statement.
- **Informative**: Appendix B (node templates, pool fee, phase-2 relay), not consensus.

### What changed

| Section | Change | Decision |
|---|---|---|
| §2 | `TREE_HASH` fixed to T1; payout templates replace `HOST_SCRIPT_MAX` | SPEC-206, SPEC-203 |
| §6 | T1 chosen; T1b the recorded alternative, its vectors non-consensus; F-2's outcome | SPEC-206 |
| §13.3.1 | `PROVER_PERMILLE` 600, `MINER_MIN_PERMILLE` 200, `WORK_S` 8/10/14/16, `WORK_M` 0/13/19/22 (provisional), `PAY_FRAC_BITS` 16; `PROVER + CANARY_RESERVE + MINER_MIN ≤ 1000` replaces `HOST_SHARE_MAX + CANARY_RESERVE ≤ 1000`; `HOST_SHARE_MAX_PERMILLE` retired | SPEC-202 |
| §13.3.3 | rewritten: provers' pay in exact integers (`POT_b`, `c(t)`, `L_n`, `F_n`, `u_n`, `U_b`, `pay(n)`, bounds, 128-bit intermediates), unclaimed and residue to the includer, `P_s` in first-paid order, `v_s = floor(P_s p / x)`, no zero-value output, miner floor against `p` | SPEC-202, SPEC-204 |
| §13.3.12 | new: rule CB-1, the record run is the last `r` transparent outputs; free head; nothing in the `scriptSig`; the pool fee outside consensus (informative note) | SPEC-204 |
| §15.2 | a record on every merge; `share` MUST be 0; `script_len ∈ {0, 23, 25, 35}`, exact templates; a merge of one has no record; 0.4.9's share rules deleted | SPEC-202, SPEC-203 |
| §15.3 | `merge_rec` in the merge's `attr` cell; BC-4 takes it as an opaque value; the node recomputes every record cell | SPEC-202 |
| §15.4 | record attribution in preorder over nested ranges | SPEC-202 |
| §15.6, §15.7 | B8 and the interactions restated for the provers' pay | SPEC-202 |
| §16.1 | `LEAFFEE` in `F_b`, not in `F_n` | SPEC-202 |
| §16.2 | W5's coinbase term; PQ sizing table | SPEC-205 |
| §14 | `coinbase.json`, `weight.json` new; `safety.json`, `bundle.json`, `bundle_rules.json` changed | — |
| Appendix B | new, informative: `getbundletemplate`, `submitbundlework`, `getbundleinputs`; the templates carry the quote tag and the run together; pool fee; phase-2 relay | SPEC-204 |

Retired: `HOST_SHARE_MAX_PERMILLE`, `HOST_SCRIPT_MAX`, `script_len = 0 ⇔ share = 0`, the share
inequality, the explicit-range host-fee list (`safety.json` kinds `host-fees` (old) and `host-ranges`);
`MERGE_PERMILLE` was never specified.

### Vectors

- `safety.json`: kind `host-fees` is now HF-1 to HF-8 (HF-1 pays 235,199 / 57,600 / 187,200 from
  `POT` 480,000, residue 1; HF-7 has two entries; HF-8 a block where the budget binds); `host-ranges`
  removed.
- `bundle.json`: claimed sub-bundles' digests change (share 0); unclaimed trees keep 0.4.9's digests
  (`one-transfer-no-host`, the recursion canary); new `records-every-template`,
  `claimed-merge-over-unclaimed-subs`, `same-script-on-sub-and-merge`; `statement-differs` gains
  `merge-claimed`, `root-claimed` (loses `another-share`); decoding rejections for the record rules.
- `bundle_rules.json`: a bundle view carries its tree and each transfer's class fee; results carry
  `POT_b`, `U_b`, every record and the owed total in place of host payouts.
- `coinbase.json` (new, 16 vectors), `weight.json` (new, 15 vectors).
- Every other file is unchanged byte for byte (`canary.json`, `tree.json`, `statement*.json`, ...).

### For the circuit teams

- **System A** (`yugen-proof-a` `bundle2.rs`): the merge program reads a 32-byte `merge_rec` (4 words)
  as the sub-bundle program reads `host_rec`, and writes it into the node's `attr` cell in place of the
  32 zero bytes; the sub-bundle program is unchanged (opaque `host_rec`). New merge keys (all depths);
  sub-bundle keys unchanged. Measure the merge program with the record (C-18). With `TREE_HASH` = T1,
  drop the T1b leaf program variant.
- **System B** (`yugen-proof-b2` `bundle.rs`, `bvirt.rs`): `top_statement` of a published merge takes
  `merge_rec` (4 witness wires) at the top node in place of the zero cell; internal `H_int` nodes are
  unchanged; sub-bundle unchanged. New merge keys. Measure with the record (C-18). T1 confirmed.
- **Both:** redo `ab-statement-equivalence.md` for the merge cell; re-derive `WORK_S`/`WORK_M` from
  absolute GPU job times on the reference card, both systems summed, unloaded, median of ≥ 5, scaled
  to `WORK_S[4]` = 16, before activation. Payout templates, the pay formula, the coinbase run and W5
  are outside the circuits.

### For the node lines (ycash-dd, ycash6, kogany)

- Decode records on every merge; refuse `share ≠ 0` (`Share`), non-template scripts and a merge of
  one with a record (`HostScript`); recompute `host_rec` and `merge_rec`.
- Compute the provers' pay per bundle (§13.3.3, 128-bit arithmetic), `P_s` in first-paid order,
  `v_s = floor(P_s p / x)`; check CB-1 (`bad-cb-records`); nothing read from the `scriptSig`.
- W5 with the coinbase term in weight and bytes.
- Templates (not consensus, Appendix B): `getbundletemplate`, `submitbundlework`, `getbundleinputs`;
  `getblocktemplate` / `getcoinbasetemplatefor` emit the run as the last outputs together with the
  Yellowback quote tag in the `scriptSig` and an explicit pool-fee field; phase-2 relay before a second
  bundling pool.

## 0.4.9

**The bundle tree shape 4/4/5.** Applies the lead architect's decision of 2026-11-20 (`yugen-proofs`
`docs/decision-tree-shape.md` §5; study `docs/design-tree-shape.md`, referee
`docs/tree-shape-referee.md` conditions 2, 7, 8, `docs/design-b-aggregation.md`,
`docs/lemma-tree-extraction.md` rev 5.3) as SPEC-201. **STATEMENT** (bundle circuits only: the
fan-out and depth bounds of BC-1, BC-3, BC-4) and **NODE** (the decoding limits of §15.2). Leaf
circuits are unaffected.

### For the circuit teams

The encoding of a tree, the six cells of a node digest, every hash and every identifier are as at
0.4.8; only the bounds change. A circuit built for 16/16/3 MUST be re-bounded:

- **BC-1:** `1 ≤ n ≤ 4` leaves a sub-bundle (was 16).
- **BC-3:** `1 ≤ k ≤ 4` children a merge (was 16); `depth_c ≤ 4` (was 2), so a merge's depth is
  1 to 5 and a sixth level has no satisfying assignment; `proofs_c < 2^17` unchanged (an honest
  count is now at most 5,461).
- **BC-4:** the merge's depth cell is 1 to 5.
- **System A:** re-pin the consensus seeds and keys for the depth-5 merge program (the merge depth
  bound is a circuit constant), and walk the node box at depths 4 and 5 (referee condition 2's
  lower edges) before the row is consensus. S(4), M(4) lie well inside row 9's `2^27`.
- **System B:** BC-3's depth bound becomes `depth_c ≤ 4`; prove a capacity-4 level-0 node and an
  arity-4 merge at levels 4 and 5 within 12 GiB, and show the carried wiring claims at level 5
  stay inside the certified row's `k_q`. B proves each published merge as internal arity-2 nodes
  under `H_int` (`0xbf`, reserved at 0.4.7, SPEC-198): B-private, not consensus-visible.
- Neither system's soundness rows change: `MAX_TREE_PROOFS` stays 20,000 (now unreachable).

### Node rules (NODE)

`BUNDLE_LEAVES_MAX` 16 → 4, `BUNDLE_ARITY_MAX` 16 → 4, `BUNDLE_DEPTH_MAX` 3 → 5. A tree holds at
most 4,096 transfers and 5,461 proofs. `BUNDLE_TRANSFERS_MAX` (16,384) and `MAX_TREE_PROOFS` (20,000)
are kept and still checked; no tree that decodes can reach either (condition 8: no re-certification).
No fixed-arity padding (condition 7, the lead agent's decision); residual: the merge grouping is
public. §2, §15.2 (limits, depth sentence, "What the bound admits" rewritten, tree-shape privacy),
§15.3 (the merge depth "1 to 5", BC-1, BC-3, BC-4, B's internal nodes after BC-5), §14's
`bundle.json` row and the version history at the top.

### Vectors

`bundle.json` only (`"0.4.9"`); **the other 23 files are byte for byte as at 0.4.8**. Kind
`tree-limits` (8) replaced by `tree-shape` (8): the full 4/4/5 tree (4,096 transfers, 5,461 proofs)
accepted, one leaf, one leaf under five merges, a merge of 4 and a sub-bundle of 4 accepted; a sixth
merge level (`Depth`), a merge of 5 (`Arity`) and a sub-bundle of 5 (`Count`) refused. Decoding
rejections 33 → 31: `sub-bundle-of-17`, `merge-of-17`, `depth-four` become `sub-bundle-of-5`,
`merge-of-5`, `depth-six`; `more-than-16384-transfers` and `more-than-max-tree-proofs` removed
(unreachable within the shape).

### Reference and tools

`yugen-ref`: the three constants; `vectors_bundle::tree_shape_vectors`; tests
`the_full_tree_holds_4096_transfers`, `tree_limits_and_shapes` re-bounded, and the proof-count
tests check `check_tree` directly on trees outside the shape (97 tests). `check_bundle.py`: the
bounds and kind `tree-shape`. `tools/rule_mutations.py`: M122 to M125 (125). `tools/checker_reverts.py`:
SPEC-201a to d; SPEC-109's revert retired, its check unreachable (120).

## 0.4.8

**The models' re-check at 0.4.7.** Applies `yugen-models` `docs/findings.md` (`e61804a`), S-7 and
S-8, as the lead decided them: SPEC-199 and SPEC-200. **WALLET** (and host), text and vectors; no
node rule changes.

### For the circuit teams

**No circuit statement changes**, and no statement vector moves. `host_index.json` gains two kinds;
**the other 23 files are byte for byte as at 0.4.7**. No new hash identifier.

### Wallet and host rules (WALLET)

1. **SPEC-199 (S-7), §17.5, §17.8 item 2.** A catch-up sync receives from both hosts the count
   `n_{h'}` (`LE32`) at every boundary since the wallet's last sync, compared like the roots, and
   rebuilds the per-boundary chain `locs_{h'} = H_alocs(locs_{h'−16} || locators n_{h'−16} …
   n_{h'} − 1)`; only the current `aroot_h` is checked. Counts that differ, fall or do not account for
   the downloaded locators are a host fault (one reaction). Bytes: 4 per further missed boundary per
   host (8 for the pair; 576 a missed day, 768 at the 96-boundary limit, about 210 KB a year of chain
   for a restore). One hash over the whole delta was considered and rejected: it makes the root
   per-wallet (decision record).
2. **SPEC-200 (S-8), §17.5, §17.8 item 3.** Cover address indices uniform in `[0, n_h)` (64-bit
   draw mod `n_h`); while `n_h = 0` no address query, real or cover, and no address check, the same
   for every wallet.

### Vectors

`host_index.json` (`"0.4.8"`): new `addr-catch-up` (5: one boundary; three with one empty; five;
the hosts' counts differ; counts fall) and `addr-cover-range` (5: `n_h` = 0, 1, 5 with one real,
9 over full, 1,000,003).

### For the models team

Re-run `models/syncview.py` against 0.4.8: S-7 with the counts per missed boundary
(`addr-catch-up`: the rebuilt chain equals the hosts' at every boundary for gaps of 1 to 96
periods; a count mismatch gives the one reaction), and S-8 (`addr-cover-range`: no answer fails
for want of `i < n_h`; at `n_h = 0` no address query and no fault; the switch to two queries at the
first record happens at one height for every wallet). Also confirm the counts are the same
download for every wallet with the same gap.

### Reference and tools

`yugen-ref`: `hostidx::{addr_catch_up, addr_query_indices}`; test `address_catch_up_and_cover_range`.
`check_bundle.py`: the two kinds. `tools/rule_mutations.py`: M118 to M121.
`tools/checker_reverts.py`: SPEC-199a, b, SPEC-200a, b.

## 0.4.7

**The models' re-check at 0.4.6.** Applies `yugen-models` `docs/findings.md` "Re-check at yugen-spec
0.4.6: answer checks, flood, recovery" (`c43e6e4`), S-5 and S-6, as the lead decided them, and the
reservation of `0xbf` for System B: SPEC-196 to SPEC-198. **WALLET** (and host), text and vectors;
no node rule changes.

### For the circuit teams

**No circuit statement changes**, and no statement vector moves. `hash.json` gains the vectors of
four new identifiers (`0x95` to `0x98`, appended; every earlier entry byte for byte as at 0.4.6) and
`host_index.json` gains three kinds; **the other 22 files are byte for byte as at 0.4.6**. `0xbf`
(`H_int`, System B's internal-node commitment, tag bytes `0x00`/`0x01`) is now reserved in §3.2:
System B private, not consensus-visible; no circuit changes (SPEC-198).

### Wallet and host rules (WALLET)

1. **SPEC-196 (S-5), §17.5, §17.8 items 2, 3, §18.6 (D).** Address records served as an append-only
   table under `aroot_h = H_aroot(LE32(h) || LE32(n_h) || top_h || locs_h)` (new identifiers
   `addr-leaf` 0x95, `addr-node` 0x96, `addr-locs` 0x97, `addr-root` 0x98), published by both hosts
   each sync and compared. An answer is a 3,270-byte entry (locator, `LE16(len)`, record padded to
   2,468, 24-sibling path); every address answer, real or cover, is checked against the root with
   SPEC-192's one reaction, so the address exception is gone. A real answer that passes but fails
   §12.3 is a record both hosts committed to: the need is closed, no visible reaction. The wallet
   holds the locator list (32 bytes per new locator a sync) and finds indices locally. Costs: +802
   bytes per answer, +3,208 bytes a sync, +72 bytes of roots and counts a sync. Residual stated: a
   corrupted real answer delays its payment one sync (one bit to a colluding payee per corruption,
   each paid with a fault report and a host switch). New parameters `ADDR_TREE_DEPTH` (24,
   provisional) and `ADDR_RECORD_MAX` (2,468).
2. **SPEC-197 (S-6), §17.8 item 3, §18.6 (D).** Text: the flooded request takes one slot a round, at
   most `ceil(4 / (R + 1))` a sync; the others get the rest (at most 3, fewer when `R ≤ 2`);
   oldest-match wait `ceil(R / 3)`.
3. **SPEC-198, §3.2.** `0xbf` reserved (text).

### Vectors

`host_index.json` (`"0.4.7"`): new `addr-root` (1: tree top, `locs`, root over four records),
`addr-answer` (6: all pass; a corrupted real and a corrupted cover answer, one reaction; nonzero
padding; a committed record that does not open, closed with no reaction; the two hosts' roots
differing), `flood-rounds` (6). `hash.json`: vectors for `0x95` to `0x98`.

### For the models team

Re-run `models/syncview.py` against 0.4.7: S-5 with the address answer checked against the root
(`addr-answer`: a corrupted real and cover answer give one reaction; the committed-invalid record
gives none; the one-sync delay of a corrupted real answer is the stated residual of §18.6 (D)), and
S-6's per-round slots (`flood-rounds`). Also check that the locator-list download and the two roots
are the same for every wallet.

### Reference and tools

`yugen-ref`: `hostidx::{addr_leaf, addr_node, addr_tree, addr_locs, addr_root, addr_entry,
check_addr_answer, AddrOutcome, addr_outcome, flood_rounds}`, `params::{ADDR_TREE_DEPTH,
ADDR_RECORD_MAX, ADDR_ENTRY}`, `hash::RESERVED_IDS`; test `address_answers_under_a_root_and_flood_rounds`.
`check_bundle.py`: the three kinds; `check_vectors.py`: `0xbf` used by no vector;
`check_kem_aead.py`: every real address answer that passed opens or not as recorded.
`tools/rule_mutations.py`: M114 to M117. `tools/checker_reverts.py`: SPEC-196a, b, c, SPEC-197.

## 0.4.6

**The models' re-check at 0.4.5.** Applies `yugen-models` `docs/findings.md` "Re-check at yugen-spec
0.4.5: slim slice and sync privacy" (`9f14368`), S-1 to S-3, and the backlog-warning wording, as the
lead agent decided them: SPEC-192 to SPEC-195. **WALLET**, text and vectors; no node rule changes.

### For the circuit teams

**No circuit statement changes**, and no statement vector moves: only `host_index.json` changes;
**the other 23 files are byte for byte as at 0.4.5**.

### Wallet rules (WALLET)

1. **SPEC-192 (S-1), §17.1, §17.8 item 3.** Every retrieval answer, real or cover, is checked by one
   rule per kind (slot: the slim entry at its index; path: subtree roots; address: format); any
   failure gives one reaction (fault report as an item 6 post after the session, next sync with the
   other host), independent of which answer failed. A real address answer failing only §12.3's
   client rule is kept local (retried, shown unresolved): a cover address answer cannot be checked
   that far.
2. **SPEC-193 (S-2), §17.8 items 3, 4.** Dropped matches recovered by a full restore only; cost
   bandwidth for a flooded wallet (about 1.19 GB a day of chain at full blocks, 1.38 MB at ten
   transfers a block).
3. **SPEC-194 (S-3), §17.8, §18.6 (D).** Text: a flooded request takes one slot a round; others wait
   at most `ceil(R / (SYNC_SLOT_QUERIES − 1))` syncs.
4. **SPEC-195, §17.8 item 3.** Backlog warning `expiry < wait`, none at equality.

### Vectors

`host_index.json` (`"0.4.6"`): new `answer-checks` (1: three cases over four slot answers, two real and
two cover; a corrupted real and a corrupted cover answer give one reaction), `answer-reaction` (7:
slot, path and address answers, real and cover), `flood-wait` (5), `flood-recovery` (3); `slot-queries`
gains `slot-flooded-four-others-share-three` (7); `backlog-delay` gains two equality cases (6).

### For the models team

Re-run `models/syncview.py` against 0.4.6: the S-1 trace with every answer checked (kinds
`answer-checks`, `answer-reaction`; and the address exception of SPEC-192: a real address answer
failing decryption gives no visible reaction), S-2 with full-restore recovery (`flood-recovery`),
S-3's wait (`flood-wait`, `slot-queries`), `backlog-delay` at equality.

### Reference and tools

`yugen-ref`: `hostidx::{AnswerKind, Reaction, session_reaction, dropped_recovery, flood_other_wait,
backlog_warn}`; test `answer_checks_full_restore_flood_wait_and_warning`. `check_bundle.py`: the four
new kinds, an unknown host-index kind now fails. `tools/rule_mutations.py`: M110 to M113.
`tools/checker_reverts.py`: SPEC-192a, b, SPEC-193 to SPEC-195.

**Results (2026-11-20).** Vectors regenerated and compared byte for byte on `aarch64-apple-darwin`,
`x86_64-apple-darwin` (Rosetta 2) and `wasm32-wasip1` (Node `node:wasi`): identical, 24 files; only
`host_index.json` differs from 0.4.5. All 95 tests pass on each target (one ignored search).
`check_vectors.py` (2,678 values), `check_statement.py`, `check_bundle.py` (1,222 values, 93
host-index vectors) and `check_kem_aead.py` (159 values) pass. Rule mutations: 113 of 113 caught,
none by timeout (`target/logs/mutations-046.log`). Checker reverts: 109 of 109 detected
(`target/logs/checker-reverts-046.log`).

## 0.4.5

**The slim slice, and the models' sync-privacy findings.** Adopts option (v) of `yugen-proofs`
`docs/design-private-tag-filtering.md` (`d53ea58`) with every condition of `docs/slim-slice-referee.md`
(`f7ca82e`), recorded in `docs/decision-request-tag-retrieval.md` (`1258ac6`): SPEC-184 to SPEC-187.
Applies `yugen-models` `docs/findings.md` "Re-check at yugen-spec 0.4.4: sync privacy" (`ac8e5c4`),
P-1 to P-5: SPEC-188 to SPEC-191. **WALLET** (host and wallet rules), text, and vectors; no node
rule changes.

### For the circuit teams

**No circuit statement changes.** C0 to C11, the witness, P1 to P9 and their lengths, every hash
input of the statement and Appendix A are as at 0.4.4. The tag derivation does **not** enter the
statement: `itag` is unconstrained bytes of the transfer (§7.6), and `n_j` enters no constraint and
is not in the transfer. Its new derivation changes the **values** of `m`, the transfer bytes and
the bundle digests of every vector whose transfer pays a request, so circuit teams re-pin to
0.4.5's `statement.json` and `statement_t1b.json`; nothing in a circuit changes. The wallet
circuits are unaffected; the wallet *software* computes `n_j` and the new tag. Nine vector files
change (`bundle`, `hash`, `host_index`, `prechecks`, `request`, `statement`, `statement_t1b`,
`tags`, `transfer`); **the other 15 are byte for byte as at 0.4.4** (SHA-256 against
`target/vectors-0.4.4.sha256`, written from `spec-0.4.4`).

### Wallet and host rules (WALLET)

1. **SPEC-184, §7.6, §9.3, §17.1, §17.8, §3.2, §2.** `n_j = trunc_8(H_nonce(nf_1 || j))` (new `0x36`,
   fixed, 33); `itag_j = trunc_6(PRF_tag(k, LE32(asset) || n_j))` (`0x33` body 69 → 44). Live wallets
   download the slim slice (`itag || n_j`, 14 B per output) and fetch matches by `SYNC_SLOT_QUERIES`
   (4) DPF slot queries per sync and host, real or cover; restore downloads the full 60-byte slots.
   Traffic per wallet per day (incoming payments only): 0.69 MB (357 KB down, 336 KB up) against
   1.38 MB at ten transfers a block (1.99×); 278 MB against 1.19 GB at full blocks (4.28×).
2. **SPEC-185 (M-1), §17.8.** Slot-query domain: one nine-slice window `t − 8 … t` per sync,
   indexed by global position; about 0.54 core-s a query a host at full blocks (scaled, W-4 owed).
3. **SPEC-186 (M-2), §17.8, §9.3.** Carry queue in turn by request; flood flag above
   `SLOT_FLOOD_BOUND` (16); matches leaving the window dropped and recovered by restore.
4. **SPEC-187 (m-2), §17.1.** Fetched slots checked (`itag`, `n_j`, position, count, padding);
   `H_slim` (new `0x94`) compared between the hosts.
5. **SPEC-188 (P-1), §17.8.** Queries first in a session, for needs pending at its start; syncs at
   `h ≡ 0 (mod 16)`.
6. **SPEC-189 (P-2, P-4), §17.8 item 6, §18.6 (F).** Posts and broadcasts in their own sessions at an
   independent random height, over an anonymising transport (MUST, stated by property); assumption
   and deployment cost in §18.6 (F).
7. **SPEC-190 (P-3), §17.8, §2.** `SYNC_ADDR_SLOTS` (4) bucket lists per epoch, cover-padded.
8. **SPEC-191 (P-5), §17.8.** Backlog wait `ceil((B + 1) / count)` syncs stated; expiry warning; a
   wallet MUST NOT raise its own counts.

### Vectors

- `tags.json`, `request.json` (`"0.4.5"`): `n_j` and the new `itag`.
- `host_index.json` (`"0.4.5"`): `itag-slice` gains `slim`, `slim_hash`, `matched_entry`, `fetched`
  (five served slots, one accepted) and `found[].offset`; new `slot-flood` (1), `slot-queries` (6,
  among them `slot-flooded-request-does-not-delay-another`), `slot-window` (2), `sync-order` (3),
  `addr-slots` (5), `post-session` (3), `backlog-delay` (4).
- `hash.json`: `0x33` body length, `0x36` and `0x94` appended. `transfer.json`, `statement.json`,
  `statement_t1b.json`, `bundle.json`, `prechecks.json`: values of transfers paying a request.

### For the models team

Re-run `models/syncview.py` against 0.4.5: kinds `sync-order`, `addr-slots`, `post-session`,
`backlog-delay`, `slot-queries`, `slot-window` and the existing `sync-queries` of `host_index.json`;
extend the owed transcript check of §17.8 to a wallet paid `SYNC_SLOT_QUERIES + 1` times in one sync
against one paid once, and to a flooded request (`slot-flood`).

### Reference and tools

`yugen-ref`: `transfer::nonce`; `hostidx::{slim_of_slot, slim_slice, slim_hash, slim_scan,
check_fetched, slot_window, window_index, slot_queries, sync_session, bucket_list_keys,
backlog_wait, SESSION_ORDER, ListKey}`; constants `SYNC_SLOT_QUERIES`, `SLOT_FLOOD_BOUND`,
`SLOT_WINDOW_SLICES`, `SYNC_ADDR_SLOTS`, `SYNC_PERIOD_BLOCKS`; tests
`slim_slice_scan_fair_slot_queries_and_fetched_checks` and
`sync_session_order_fixed_bucket_lists_and_backlog_wait`. `tools/rule_mutations.py`: M93 re-pointed,
M96 to M109 added. `tools/checker_reverts.py`: SPEC-176a, b re-pointed, SPEC-184a to d, SPEC-185,
SPEC-186a, b, SPEC-187, SPEC-188 to SPEC-191 added.

**Results (2026-11-20).** Vectors regenerated and compared byte for byte on `aarch64-apple-darwin`,
`x86_64-apple-darwin` (Rosetta 2) and `wasm32-wasip1` (Node `node:wasi`): identical, 24 files; nine
differ from 0.4.4 as listed, the other 15 have unchanged SHA-256 against
`target/vectors-0.4.4.sha256`. All 94 tests pass on each target (92 at 0.4.4; two added; one ignored
search). `check_vectors.py` (2,678 values), `check_statement.py`, `check_bundle.py` (1,144 values, 74
host-index vectors) and `check_kem_aead.py` (159 values, run with the repository's `.venv`) pass.
Rule mutations: 109 of 109 caught, none by timeout (`target/logs/mutations-045.log`). Checker
reverts: 104 of 104 detected (`target/logs/checker-reverts-045.log`).

## 0.4.4

**Privacy: the review beside the proof systems.** Applies `yugen-proofs`
`docs/privacy-elsewhere-review.md` (`a622179`; it read 0.4.2, and each finding was confirmed to
apply unchanged to 0.4.3) and review R-25, with the lead architect's decisions. SPEC-176 to
SPEC-183. **WALLET** (host and wallet rules), text, and vectors; no node rule changes.

### For the circuit teams

**No circuit statement changes.** C0 to C11, the witness, the public inputs P1 to P9 and their
lengths, every hash input of the statement, identifier and encoding, the transfer hash's body and
`m`'s computation, the bundle statement and Appendix A are as at 0.4.3. The statement does not
constrain `itag` (§7.5, §7.6); its derivation changes, so the **values** of `m` (and of the
transfer bytes and bundle digests) move in every vector whose transfer pays a request: circuit
teams re-pin their test vectors to 0.4.4's `statement.json` and `statement_t1b.json`; nothing in a
circuit changes. Nine vector files change (`bundle`, `hash`, `host_index`, `prechecks`,
`request`, `statement`, `statement_t1b`, `tags`, `transfer`); **the other 15 are byte for byte as
at 0.4.3** (SHA-256 unchanged against `target/vectors-0.4.3.sha256`, written from `spec-0.4.3`).

### Wallet and host rules (WALLET)

1. **SPEC-176 (L-1), §7.6, §9.1, §9.3, §17.1, §3.2.** The request tag is per payment:
   `itag_j = trunc_6(PRF_tag(k, LE32(asset) || nf_1 || j))` (identifier `0x33`, body 69 bytes, was
   36). Only a holder of the request links payments to it. The incoming index is a slice of every
   slot in position order with `count = 1`, downloaded whole; the holder scans it; the incoming tag
   table and its published count are gone. Cost: 60 bytes per applied output per wallet (about
   1.19 GB a day at full blocks; 1.38 MB a day at ten transfers a block); `S × R` keyed SHAKE256
   calls per slice.
2. **SPEC-177 (L-2, R-25), §17.8 new, §17.2, §17.6, §2.** Fixed retrieval pattern: a sync every
   `SYNC_PERIOD_BLOCKS` (16) blocks at a random delay; whole downloads of slices, outgoing tables
   (restore), package and mailbox bucket lists; exactly `SYNC_PATH_QUERIES` (8) and
   `SYNC_ADDR_QUERIES` (2) private-retrieval queries per sync and host, real or cover, excess
   carried. Cost per sync and host: about 5.8 KB up, 30.7 KB plus two address records down, 10 DPF
   evaluations over the tables. A two-wallet indistinguishability check is listed for the models.
3. **SPEC-178 (L-3), §17.7.** A wallet's own transport keys are fresh per session.
4. **SPEC-180, §7.5.** Devices sharing a seed send from different accounts.

### Text

5. **SPEC-179, §18.6 (E):** package flags reveal recipient type and memo presence; stated; a
   "uniform" wallet option.
6. **SPEC-181, §18.6 (C):** `H_sig` as a PRF keyed by `salt_d` is an explicit assumption.
7. **SPEC-182, §10.2, §18.6 (B):** ANO-CCA required; [MX23] (ePrint 2022/1696) Theorems 2, 3 and
   Corollaries 1, 2 prove it for round-3 Kyber in the QROM under MLWE with an SPR-otCCA DEM;
   [GMP22] (ePrint 2021/708) §5.4 leaves Kyber open and Theorem 2 gives robustness from an FROB
   DEM. Neither covers FIPS 203 ML-KEM's transform; the carry-over is owed; robustness is not
   relied on (§10.3).
8. **SPEC-183, §17.6, §18.6 (A):** two-host non-collusion stated: colluding hosts learn every read,
   from old logs too.

### Vectors

- `tags.json`, `request.json` (`spec_version` `"0.4.4"`): `itag` per payment; `request.json`
  gains `second_payment` per vector (an unrelated tag, its `cm`).
- `host_index.json` (`"0.4.4"`): the incoming `tag-table` replaced by `itag-slice` (slots in
  position order, a request paid three times, the holder's scan); `sync-queries` ×6 appended.
- `hash.json`: the `0x33` body length. `transfer.json`, `statement.json`, `statement_t1b.json`,
  `bundle.json`, `prechecks.json`: values of transfers paying a request (tag bytes, hashes, `m`).

### Reference and tools

`yugen-ref`: `transfer::itag(k, asset, nf_1, j)`; `hostidx::sync_queries`, `Query`;
`SYNC_*` constants; test `l1_per_payment_tags_and_l2_fixed_sync_counts`. `tools/rule_mutations.py`
gains M93 to M95; `tools/checker_reverts.py` gains SPEC-176a, b and SPEC-177.

**Results (2026-11-19).** Vectors regenerated and compared byte for byte on `aarch64-apple-darwin`,
`x86_64-apple-darwin` (Rosetta 2) and `wasm32-wasip1` (Node `node:wasi`): identical, 24 files; nine
differ from 0.4.3 as listed, the other 15 have unchanged SHA-256 against
`target/vectors-0.4.3.sha256`. All 92 tests pass on each of the three targets (91 at 0.4.3; one
added; one ignored search, as before). `check_vectors.py` (2,633 values), `check_statement.py` and
`check_bundle.py` (1,055 values; the incoming tag table's lookups are gone, `itag-slice` and
`sync-queries` added) pass. Rule mutations: 95 of 95 caught, none by timeout
(`target/logs/mutations-044.log`). Checker reverts: 92 of 92 detected. SPEC-178 to SPEC-183 are text
and have no mutation or revert. `check_kem_aead.py` not run (needs `kyber_py`, not installed in this
worktree).

## 0.4.3

**The models' re-check of 0.4.2 and the ruling on how soundness is claimed.** Applies `yugen-models`
`docs/findings.md` at `07eb594`, "Re-check at yugen-spec 0.4.2" (M-1, M-2, R-2, A-4, V-4, all low;
everything else closed), with the lead architect's decisions on each, and plan decision SQ-54 ("Keep
256-bit, state both"). SPEC-170 to SPEC-175; SPEC-167 amended, not rewritten. **NODE**, **WALLET**
and text.

### For the circuit teams

**No circuit statement changes.** C0 to C11, the witness, the public inputs P1 to P9 and their
lengths, every hash input, identifier and encoding, the transfer hash and `m`, the bundle
statement, `pi`, `E_A`, `E_B`, `bstmt`, every node digest and Appendix A's query counts are as at
0.4.2. The maturity trigger (§13.3.5) and the wallet's re-make rule (§8.4) are evaluated by nodes
and wallets outside the proofs; §18 and Appendix A change in wording only (how category 1 is
claimed), with no parameter, digest length or count changed. Two vector files change, `safety.json`
and `anchor.json`, node and wallet rules only; **the other 22 files are byte for byte as at 0.4.2**
(SHA-256 unchanged against `target/vectors-0.4.2.sha256`, written from `spec-0.4.2` before any
change).

### Node rules (NODE)

1. **SPEC-170 (M-1), §13.3.5, §13.3.1: the maturity trigger less the fee excess.** `M` doubles when
   what the `OUTFLOW_WINDOW` blocks before the output's block counted to `G`, **less the fee excess
   counted in them**, exceeds `MATURITY_DOUBLE_PERMILLE` of `B`. 0.4.2 included the excess (SPEC-167),
   so sustained fee load alone doubled every honest maturity (from 1,512 bundled transfers a block at
   `BASE_FEE` with a full pool at `RATCHET_C0`). The excess still counts to `G`; the forger's bound
   holds under both readings. The honest exit delay is stated: a withdrawal queued by the excess
   (only above about 1,312.5 YEC at `RATCHET_C0`) waits at most 1,151 blocks and then matures 1,152,
   2,303 unpaused blocks (0.4.2: 3,455; 0.4.1: 1,152); the bound with `n` entries ahead,
   `OUTFLOW_WINDOW × (n + 1) + 2 × EXIT_MATURITY`, is the models'.
2. **SPEC-171 (M-2), §13.3.5: the trigger's window.** Heights `h − OUTFLOW_WINDOW` to `h − 1` for an
   output of block `h` (its own block not read), against `B` at the start of block `h`; a served
   queue entry's output is created at its serving block. 0.4.2 left both open, a fork hazard.

### Wallet rules (WALLET)

3. **SPEC-173 (A-4), §8.4.** A wallet re-makes a **transfer** when every version of it (same `nf_1`)
   is dropped; a payment of several transfers is judged transfer by transfer.

### Text

4. **SPEC-172 (R-2), §13.3.4:** conservation counts each upgrade's activation funding.
5. **SPEC-174 (V-4):** the `"anchor-height-floor"` traces apply the floor alone (no new `BRANCH_ID`)
   and show it insufficient.
6. **SPEC-175 (SQ-54), §18, §18.1, §18.5, §15.3, A.1, A.3:** category 1 soundness is claimed on attack
   cost ([CFP] §4.A.5); beside it the proven bounds (quantum `2^69.58` / `2^70.45` queries against
   `2^64`; classical 114.74 bits, 114.81 at A's nodes, against 128; 126.6 withdrawn), what "proven"
   rests on, and that no tree figure is an unconditional theorem (each holds under the recursion
   heuristic C2 and the open obligations listed). Figures from `yugen-proofs`
   `docs/decision-qrom-counting.md` §7 (revision 10.1) and the referee reports; not recomputed.

### Vectors

- `safety.json` (`spec_version` `"0.4.3"`, 240 vectors, was 236). Changed in place: the five
  `canary-release-trace` vectors under rule `"anchor-height-floor"` (V-4: `branch_after` keeps the
  first identifier; `models-r1-held-claims` pauses at block 3, `held-claim-future-anchor-freeze`
  freezes at 3, `upgrade-without-clear-kills-held-claims` pauses and freezes, the other two refuse
  by the floor). Appended (4): `maturity-trigger` ×4 (`own-block-and-block-before`,
  `queued-entry-served-in-a-later-window`, `fee-excess-full-window`, `models-m1-units`).
- `anchor.json` (`spec_version` `"0.4.3"`, 34 vectors, was 30): appended `wallet-remake-transfers` ×4.

### Reference and tools

`yugen-ref`: `BlockOutflow`, `trigger_outflow`, `trigger_outflow_0_4_2`, `trigger_outflow_own_block`,
`maturity_blocks_with`; `CanaryUpgrades::upgrade` changes the identifier only under `Branch`;
`wallet::transfers_to_remake`. New tests: `m1_m2_maturity_trigger_reads_the_blocks_before_less_the_excess`,
`v4_anchor_floor_alone_lets_held_claims_fire`, `a4_remake_judged_transfer_by_transfer`.
`spec/check_vectors.py` recomputes `maturity-trigger` and `wallet-remake-transfers`, applies the
floor alone and requires a held claim to fire under it. `tools/rule_mutations.py` gains M88 to M92;
`tools/checker_reverts.py` gains SPEC-170, SPEC-171a, b, SPEC-173, SPEC-174, and R-1b follows the
checker's new text.

**Results (2026-11-19).** Vectors regenerated and compared byte for byte on `aarch64-apple-darwin`,
`x86_64-apple-darwin` (Rosetta 2) and `wasm32-wasip1` (Node `node:wasi`): identical, 24 files; only
`safety.json` and `anchor.json` differ from 0.4.2 (SHA-256 of the other 22 unchanged against
`target/vectors-0.4.2.sha256`). All 91 tests pass on each of the three targets (88 at 0.4.2; three
added; one ignored search, as before). `check_vectors.py` (2,593 values), `check_statement.py` and
`check_bundle.py` (1,111 values) pass. Rule mutations: 92 of 92 caught, none by timeout. Checker
reverts: 89 of 89 detected. SPEC-172 and SPEC-175 are text and have no mutation or revert.

## 0.4.2

**The models' re-check of 0.4.1 and two rulings of the lead architect.** Applies `yugen-models`
`docs/findings.md` at `890fe58`, "Re-check at yugen-spec 0.4.1" (R-1, A-3, questions (a) and (b),
V-3), the lead architect's ruling on the fee budget (the models' option (v) of
`docs/fee-budget-options.md`, "Triple pay, same safety"), and the ruling on the QROM counting
convention (`yugen-proofs` `docs/decision-qrom-counting.md` revision 1, `a214558`). SPEC-163 to
SPEC-169. **NODE**, **WALLET**, text and proof parameters.

### For the circuit teams

**No circuit statement changes.** C0 to C11, the witness, the public inputs P1 to P9 and their
lengths, every hash input, identifier and encoding, the transfer hash's body and `m`, the bundle
statement, `pi`, `E_A`, `E_B`, `bstmt` and every node digest are as at 0.4.1. §7.2 now says which
`BRANCH_ID` a node puts into the transfer hash after a later network upgrade (the one in effect at
the block's height); at Yugen's activation that is §2's value, so no byte computed at 0.4.1
changes. **What does change for the proof teams is Appendix A's query counts** (SPEC-168, the
"every t" convention): system A rows 7 and 8 (233, 165, 165, 165 / 380, 173, 173, 173; 233, 166,
168, 185 / 386, 174, 180, 228, calculator figures), row 9 to be restated from the build's re-run,
system B 192 at rate 1/8 (385, 235, 174); proofs built at the earlier counts are below the rows.
These are proof parameters (`descriptor(row)`), not statements; the proof sizes, `LEAF_PROOF_MAX_A`,
`LEAF_PROOF_MAX_B`, `LEAF_RESERVE`, `LEAF_PROOF_FEE` and the capacity figures of §16.2 are marked
to be restated from measurement at those counts and were not recomputed. Two vector files change,
`safety.json` and `anchor.json`, both node and wallet rules only; **the other 22 files are byte for
byte as at 0.4.1** (SHA-256 unchanged against `target/vectors-0.4.1.sha256`, written from `main` at
`spec-0.4.1` before any change).

### Node rules (NODE)

1. **SPEC-163 (R-1), §13.2.1, §13.2.2, §7.2, §13.3.2: the release rule enforced.** A canary record
   is cleared only at the activation height of a network upgrade, and every network upgrade has a
   `BRANCH_ID` no earlier one used; values covering `BRANCH_ID` use the one in effect at the block's
   height. A claim held from before an upgrade, or a replay of a fired one, is invalid after it.
   The clear re-arms the canary ("accepted since the record was last cleared"); a running pause, a
   freeze and recorded bounty claims stand; the mempool drops transactions made under the earlier
   identifier; the clear is in the undo record. 0.4.1's "transport or `BRANCH_ID`" obligation is
   removed. Under 0.4.1's reference a fired canary was never re-armed.
2. **SPEC-164, §13.3.4: the reserve re-armed.** At the clear `unfired` rises by one and the
   upgrade's activation funding brings `Rc` up to `unfired × BOUNTY_AT_CLAIM` (at most one
   `BOUNTY_AT_CLAIM` a re-armed canary), before the confirmed bounty claims are paid. New here.
3. **SPEC-167, §13.3.5, §13.3.1, §13.3.10, §16.2, §18.1: the fee excess counted to `G`** (the
   lead architect's ruling on option (v)). `p0 = min(x, kf)`, `e = min(x − p0, af, K − G)`, `p = p0
   + e`, `G += e`, `af = floor(floor(K × OUTFLOW_FEE_EXCESS_PERMILLE / 1000) / OUTFLOW_WINDOW)`,
   `OUTFLOW_FEE_EXCESS_PERMILLE` = 500 (provisional, `≤ 1000`). At `RATCHET_C0` `af` = 113,932,291
   zatoshi; a block is paid in full up to 1,743 bundled transfers at `BASE_FEE` while `G` has room
   (581 whatever `G` holds); at 10 / 50 / 100 % of §16.2's capacity it is paid 0.42581 / 1.70898 /
   1.70898 YEC (0.4.1: 0.42581 / 0.56966 / 0.56966). The forger's rate is unchanged, `K + Kf`
   (3,281.25 YEC a window). Honest withdrawals can queue under heavy fee load.

### Wallet rules (WALLET)

4. **SPEC-165 (A-3), §8.4.** A wallet resubmits a transfer it waits on that is valid for the next
   block and in no mempool, and re-makes a payment only when every transfer it made for it is
   dropped.

### Text and release obligations

5. **SPEC-166, §13.3.1: the fee constraint per block of income.** A release states `x_h`, the
   fee income of its fullest design block, and meets `kf + af ≥ x_h`.
6. **SPEC-168, Appendix A: the "every t" counts**, as above; A.3's QROM bits 69.58 (A) and 70.45
   (B); the Johnson candidates 111 and 82 (DKT26, a preprint; not certified); SPEC-125 amended,
   not rewritten.
7. **SPEC-169: the vectors the models asked for (V-3).**

### Vectors

- `safety.json` (`spec_version` `"0.4.2"`, 236 vectors, was 210). Changed in place because the
  rule changed: the six `fee-outflow` vectors (fields `af_block`, `g_before` = 0, `base`, `excess`,
  `g_after`; `paid` now includes the excess), the five `fee-outflow-window` vectors (`excess_in_window`;
  fields `_0_4_1` give 0.4.1's rule) and the three `fee-budget` vectors (`af_block`, the load paid
  in full with the excess). Appended (26): `canary-release-trace` ×15 (five traces under rule
  `"0.4.2"`, `"release-rule-not-followed"` and `"anchor-height-floor"`), `system-canaries` ×1 (a
  cleared system claimed again), `canary-reserve-rearm` ×1, `fee-outflow` ×4 (the excess at `af`,
  limited by `K − G`, with `G` full, within `af`), `fee-fill` ×3, `fee-excess-trace` ×2.
- `anchor.json` (`spec_version` `"0.4.2"`, 30 vectors, was 24): the five `wallet-dropped` vectors
  gain `resubmit`; `on-chain` now has the committed hash at the anchor height (V-3); appended
  `wallet-dropped` ×2 (A-3's case) and `wallet-remake` ×4.

### Reference and tools

`yugen-ref`: `SystemCanaries::release` re-arms and returns whether the canary had fired;
`CanaryUpgrades`, `ClaimReject`, `ReleaseRule`; `CanaryReserve::rearm`; `fee_outflow(fees, owed,
kf_block, af_block, k, &mut g)` (was `(fees, owed, kf_block)`; fields `base`, `excess`),
`fee_outflow_0_4_1`, `fee_excess_per_block`, `OUTFLOW_FEE_EXCESS_PERMILLE`;
`wallet::transfer_resubmit`, `wallet::payment_remake`, `wallet::Made`. New tests:
`v_fee_excess_counted_to_g_within_k`, `v_fee_pay_at_provisional_values`,
`r1_upgrade_refuses_every_claim_held_from_before_it`, `reserve_rearm_keeps_every_unfired_claim_payable`,
`a3_wallet_resubmits_and_remakes_only_when_every_version_dropped`. `spec/check_vectors.py` recomputes
every new kind and field, replays the R-1 traces under the three rules and refuses an `on-chain`
vector whose hash is not the committed one. `tools/rule_mutations.py` gains M77 to M87 (SPEC-163 to
SPEC-167); M61's text follows the new fee outflow. `tools/checker_reverts.py` gains R-1a, R-1b,
SPEC-163, SPEC-163b, SPEC-164a, b, A-3, SPEC-165, SPEC-167a to f; SPEC-148b and O-5b follow the
checker's new text.

**Results (2026-11-19).** Vectors regenerated and compared byte for byte on `aarch64-apple-darwin`,
`x86_64-apple-darwin` (Rosetta 2) and `wasm32-wasip1` (Node `node:wasi`): identical, 24 files; only
`safety.json` and `anchor.json` differ from 0.4.1 (SHA-256 of the other 22 unchanged against
`target/vectors-0.4.1.sha256`). All 88 tests pass on each of the three targets (83 at 0.4.1; five
added; one ignored search, as before). `check_vectors.py` (2,579 values), `check_statement.py` and
`check_bundle.py` (1,111 values) pass. Rule mutations: 87 of 87 caught, none by timeout. Checker
reverts: 84 of 84 detected. V-3's check has no revert (it checks a vector's consistency, not a
rule); run on 0.4.1's `anchor.json` it refuses the `on-chain` vector.

## 0.4.1

**A safety-rules release.** Applies the step 0.7 models' findings against 0.4 (`yugen-models`
`docs/findings.md` at `4a24550`, "Findings against yugen-spec version 0.4": O-5, O-6, A-1, A-2,
P-2, the fee-rule analysis and the pause-switch analysis), each as the models checked it clean
(SPEC-156 to SPEC-162). **NODE**, **WALLET** and text.

### For the circuit teams

**No circuit statement changes.** C0 to C11, the witness, the public inputs P1 to P9 and their
lengths, every hash input, identifier and encoding, the transfer hash and `m`, the bundle
statement, `pi`, `E_A`, `E_B`, `bstmt` and every node digest are as at 0.4. Every rule that
changes is evaluated by nodes or wallets outside the proofs: how a block's fee income is paid
(§13.3.3, §13.3.5), a parameter no circuit reads (`OUTFLOW_FEE_PERMILLE`), the pause state
(§13.3.7), the wallet's re-make rule (§8.4), and text about rates, windows and releases (§7.3,
§13.2.1, §13.3.10, §18.1). Two vector files change, `safety.json` and `anchor.json`, both node and
wallet rules only; **the other 22 files are byte for byte as at 0.4** (SHA-256 unchanged against
`target/vectors-0.4.sha256`, written from `main` at `spec-0.4` before any change):
`statement.json`, `statement_t1b.json`, `prechecks.json`, `transfer.json`, `bundle.json`,
`bundle_rules.json`, `tree.json`, `hash.json`, `keys.json` and the rest. A circuit built against
0.4 is a circuit for 0.4.1.

### Node rules (NODE)

1. **SPEC-156 (O-5), §13.3.5, §13.3.3, §13.3.2: the fee budget per block.** Per block the pool
   pays out at most `kf = floor(Kf / OUTFLOW_WINDOW)` of fee income, `Kf = floor(K ×
   OUTFLOW_FEE_PERMILLE / 1000)` read at the window's first height; `p = min(x, kf)`, host outputs
   `floor(P_s × p / x)`, `x − p` to the canary reserve. 0.4's window counter `F_w` (`p = min(x,
   Kf − F_w)`) and its entry in the undo record are dropped: the rule needs no state, so the
   disconnect rule restores nothing for it beyond the coinbase and the reserve the undo record
   already lists. The extraction bound keeps `Σ Kf` (a window pays at most `OUTFLOW_WINDOW × kf ≤
   Kf`). Under 0.4 the miner of a window's first block could pay itself the whole window's budget
   from its own transfers and leave every later miner nothing.
2. **SPEC-158, §13.3.1: `OUTFLOW_FEE_PERMILLE` provisionally 250** (was 1000), and a normative fee
   constraint: a release states its design load and meets `OUTFLOW_FEE_PERMILLE ≥ 1000 × F_h / K`
   at every cap, `F_h` taken as `OUTFLOW_WINDOW` times the honest fee income of one block at that
   load. Recomputed from the specification's figures (§13.3.5, §16.2): at `RATCHET_C0`, `K` =
   2,625 YEC, `Kf` = 656.25 YEC, `kf` = 56,966,145 zatoshi a block; a bundled transfer at
   `BASE_FEE` brings 98,000 zatoshi of fee income a block (1.12896 YEC a window), so the budget
   binds above **581 bundled transfers a block** at `BASE_FEE` (13.4 % of the 4,345 a full block
   holds; 72 at `8 × BASE_FEE`; at 1000 it would be 2,325) and the leaf route never reaches it
   (at most 1,842,988 zatoshi a block). The forger's rate is `1.25 K` (3,281.25 YEC a window at
   `RATCHET_C0`) against `2K` at 1000.
3. **SPEC-157 (P-2), §13.3.7: a canary pause leaves `cool_end` unchanged.** It sets `end = max(end,
   h + PAUSE_BLOCKS + 1)` only; the cool-down follows pauses the miners started or renewed. Under
   0.4 the holder of a precomputed claim chose a 1,152-block stretch in which the miners' signal
   was refused.
4. **SPEC-162, §13.2.1: the pause switch per release.** A held canary claim fires only within
   `ANCHOR_WINDOW` blocks of the anchor height it was computed for, under one `BRANCH_ID`; a
   release that clears a system's record MUST change that system's public-input transport or the
   branch identifier. The bound (one canary pause of `PAUSE_BLOCKS + 1` per system, extended only
   by the miners) is per release.

### Wallet rules (WALLET)

5. **SPEC-159 (A-2), §8.4.** A wallet treats its transfer as dropped when it is not on the chain
   and the block at its anchor height on the chain it follows has another hash than the one the
   transfer committed to, or its anchor expired, whatever a mempool shows; it waits while that
   chain has no block at the anchor height. 0.4 read "dropped this way", i.e. from the node's
   mempool, which a remote or older node may not maintain.

### Text (no rule)

6. **SPEC-160 (A-1), §7.3, §18.1.** A miner that wins a reorganisation of depth `d ≤
   REORG_DEPTH_MAX` mines a forgery `d` blocks after the honest chain passed the window: a generic
   forgery must be found within `ANCHOR_WINDOW + REORG_DEPTH_MAX − 1` = 194 honest blocks of its
   anchor block (95 for everyone else), still after the anchor block exists, so statements stay
   fresh; the work a forgery needs is unchanged and the time it has is about doubled. The models'
   trace is the informative example. No consensus change.
7. **SPEC-161 (O-6), §13.3.10, §18.1.** The attained drain rate with both systems broken is `K +
   Kf` a window, not `K`.

### Vectors

- `safety.json` (`spec_version` `"0.4.1"`, 210 vectors, was 192). Changed in place because the
  rule changed: the six `fee-outflow` vectors (restated with `kf_block`, fields
  `window_paid_before`/`after` gone), the `fee-outflow-window` vector (the budget binds in every
  full block; fields `_0_4` give 0.4's window counter for comparison), four `extraction-bound`
  vectors and one `extraction-trace` (the fee term at permille 250). The two `fee-outflow-trace`
  vectors of 0.4 are unchanged in content and now follow the four new window vectors. The other
  178 vectors are unchanged and in place. Appended (18): `fee-outflow-window` ×4 (581, 582 at
  `BASE_FEE`; 72, 73 at `8 × BASE_FEE`), `fee-budget` ×3 (caps `RATCHET_C0`, `2 × RATCHET_C0`,
  `RATCHET_CMAX`), `fee-outflow-trace` ×1 (the models' trace under the budget per block),
  `fee-budget-trace` ×4 (O-5: the models' units and the provisional values, each under 0.4 and
  0.4.1), `pause-canary-trace` ×6 (P-2: the models' units and two traces at the provisional
  values, each under 0.4 and 0.4.1).
- `anchor.json` (`spec_version` `"0.4.1"`, 24 vectors, was 12): the twelve vectors unchanged and
  in place; appended `forgery-window` ×6 (A-1: 95, 96, 194, 194 with a depth above the maximum,
  and the models' units 2 and 4), `forgery-window-trace` ×1 (the models' `Withhold` trace), and
  `wallet-dropped` ×5 (A-2: the replaced anchor block with a mempool that still holds the
  transfer, the kept block, expiry, on chain, a chain shorter than the anchor height).

### Reference and tools

`yugen-ref`: `safety::fee_outflow(fees, owed, kf_block)` (was `(…, kf, window_paid)`; field
`window_after` gone), `fee_budget_per_block`, `fee_paid_0_4` (0.4's rule, for the vectors only),
`Pause::canary` without the cool-down, `Pause::canary_0_4` (vectors only), `Pause::signal_accepted`;
`wallet::transfer_dropped`; `transfer::forgery_window_honest_blocks`. New tests:
`fee_outflow_pays_at_most_kf_a_block_and_kf_a_window` (replaces the window test),
`o5_no_block_spends_another_blocks_fee_budget`, `fee_budget_thresholds_at_provisional_values`,
`p2_canary_never_makes_the_cool_down_refuse_miners`, `a1_forgery_window_in_honest_blocks`,
`a2_wallet_judges_dropped_by_the_anchor_block_hash`; `canary_pause` now asserts that `cool_end` is
kept. `spec/check_vectors.py` recomputes every new kind, replays the O-5 and P-2 traces under both
rules and the A-1 trace. `tools/rule_mutations.py` gains M71 to M76 (O-5, SPEC-158, P-2, A-2, A-1
twice) and M61 follows the budget per block; `tools/checker_reverts.py` gains O-5a to O-5d,
SPEC-158a and b, O-6, P-2, A-1a and b, A-2, and SPEC-148a, b, d follow the budget per block.

**Results (2026-11-19).** Vectors regenerated and compared byte for byte on `aarch64-apple-darwin`,
`x86_64-apple-darwin` (Rosetta 2) and `wasm32-wasip1` (Node `node:wasi`): identical, 24 files; only
`safety.json` and `anchor.json` differ from 0.4 (SHA-256 of the other 22 unchanged against
`target/vectors-0.4.sha256`). All 83 tests pass on each of the three targets (78 at 0.4; one
replaced, five added). `check_vectors.py` (2,442 values), `check_statement.py` and
`check_bundle.py` (1,111 values) pass. Rule mutations: 76 of 76 caught. M61 (no fee budget) first
made the `fee-budget` vector generator loop for ever (its search for the binding load had no upper
bound, and with no budget the budget never binds); the search is now bounded, M61 is caught by
three failing tests, and `rule_mutations.py` gives each mutant a timeout (900 s, the process group
killed) and counts a hang as "caught (timeout)". Checker reverts: 70 of 70 detected.

## 0.4

**The security profile release.** **This release changes encodings and digests: every vector
file but `falcon_coverage.json` changes (`safety.json` since the review's fee outflow), every commitment, nullifier, tree root,
transfer hash and leaf digest of 0.3.4 is different, and nothing of 0.3.4's statements or vectors
carries over.** It adopts profile Y (`yugen-proofs` `docs/decision-security-profile.md` revision
2, with the corrections of `docs/security-profile-referee.md`) as the lead agent decided it, open
to the lead architect's review (SPEC-133 to SPEC-145; §18 states the profile). **STATEMENT**,
**NODE** and **WALLET**.

### For the circuit teams: what changes in the leaf and bundle circuits

Every public input, constraint and hash call that changes, old → new (bytes; Keccak-f counts are
of the absorbed input at rate 136). T1 is the reference's tree shape; T1b's column applies if
task F-2 chooses it.

| Item | 0.3.4 | 0.4 | Constraint |
|---|---|---|---|
| P1 `anchor_root` | 32 | **48** | C5 |
| P2 `nf_1`, `nf_2` | 32 | 32 (unchanged) | C3, C4 |
| P3 `cm_1`, `cm_2` | 32 | **48** each | C6 |
| P4 to P6, P8 | — | unchanged (P8's byte is `auth_mode + 2(scheme − 1)`: 0 or 1 at launch) | — |
| P7 `m` | 64 | 64; its value now covers the 48-byte transfer hash (424-byte body, with the anchor block hash); **no constraint changes** | C9 |
| P9 `reg_root` | 32 | **48** | C11 |
| `pi` (bundle circuits) | 281 | **345**; `auth_mode` at 296; PC-2 on bytes 48..80 against 80..112 | BC-1 |
| `E_A(pi)` (system A's public input) | 308 bytes in, 32 out | **372 in**, 32 out; new offsets, tags `-v1` (A.1) | A-1, A-2 |
| `E_B(pi)` (system B's public words) | 36 words | **44 words** (A.2) | A-1 |
| `H_nkc(nk)` | 36 in, 32 out | 36 in, **48 out**; 1 Keccak-f | C4, C11 |
| `H_cm` | 144 in (body 140), 2 Keccak-f | **176 in (body 172)**, 2 Keccak-f, **48 out**; `nkc`, `rho` 48 | C4, C6 |
| `PRF_nf(nk, rho ‖ cm)` | 100 in, 1 | **132 in**, 1 | C4 |
| `H_rho(nf_1 ‖ j)` | 37 in, 32 out | 37 in, **48 out** | C6 |
| `H_leaf(cm)` | 36 in | **52 in**, 48 out, 1 | C5 |
| note-tree node | SHA3-256, 133 in, 1 Keccak-f, ×20 a spend | **T1: framed SHAKE256 `59 67 00 21 l 0^11 c0 c1 0^24 c2 c3`, 232 in, 2 Keccak-f, ×20**; **T1b: `59 67 00 2c l 0^11 a b`, 112 in, 1, ×40** | C5 |
| path witness a spend | 60 × 32 = 1,920 | T1 **60 × 48 = 2,880**; T1b 40 × 48 = 1,920 | C5 |
| `H_exit-tag(nkc ‖ rk)` | 68 in | **84 in**, 32 out | C11 |
| `H_reg-leaf(lo ‖ hi)` | 68 in, 32 out | 68 in, **48 out** | C11 |
| registry node | SHA3-256, 69 in, ×40 | **framed SHAKE256 `59 67 00 74 l 0^11 a b`, 112 in, 1 Keccak-f, ×40** | C11 |
| registry path a spend | 40 × 32 | **40 × 48** | C11 |
| witness `rho_i`, `onkc_j` | 32 | **48** | C4, C6 |
| `H_sig`, `H_auth`, `H_rk`, `H_nf-dummy`, Falcon F1 to F5 | — | unchanged | C3, C4, C8, C9, C10 |
| `H_leaf-pi` | 285 in, 3 Keccak-f | **349 in**, 3, 32 out | BC-2 |
| `H_bundle-node`, `bundle-list`, `bundle-kids`, `bstmt` | — | unchanged (32 bytes) | BC-2 to BC-4 |
| Keccak-f a transfer (both spends, mode 0) | tree 40 | tree **80** (both shapes): **+40** | — |
| spBCS (binding from the release that builds it) | proof salt 64, leaf salts 64; stream points 97 (as specified) | **proof salt 80; leaf salts A 80, B 96; stream points A 128 (16-byte tag), B 113** | A-9, A-10, A.3 |

The registry node and both tree shapes are framed calls: the frame `59 67 00 id`, then the level,
then zeros, so every 48-byte child starts on a 16-byte cell of its block. Vectors:
`statement.json` (T1, 144 vectors), `statement_t1b.json` (T1b, 22), `hash.json` (every body, and the
retired 0.3 node call), `tree.json` (both shapes).

**Rows added by the review's fixes (SPEC-146 to SPEC-155); no layout in this table changed from
the first 0.4 text (`b386a17`).**

| Item | First 0.4 text | After the review | Constraint |
|---|---|---|---|
| 48-byte comparisons (P1, P3, P9, `rho_i`, `onkc_j`, path siblings) | stated for digests, not tested beyond the first 32 bytes | **every equality and every packing covers all 48 bytes** (§11.3, normative); negatives alter byte 32 and byte 47 of each (SPEC-146) | C4, C5, C6, C11, BC-1 |
| position selectors of the note tree (and the registry's direction bits) | "or one-hot selectors" | **boolean, one per level set, equal to the digit of `pos`** (T1: `Σ s = 1`, `Σ k·s = g_l`; T1b and registry: one bit) (§6, SPEC-147) | C5, C11 |
| P8 (mode byte) | `auth_mode + 2(scheme − 1)` against one consensus mode | `auth_mode[scheme] + 2(scheme − 1)`, **one consensus mode per scheme** (identical at launch: scheme `0x01` only, 0 or 1) (SPEC-150) | PC-1, BC-1, BC-3 |
| system B's Merkle hash (binding from the release that builds it) | §3.3 BLAKE3, A.3 SHA-256 | **BLAKE3 `derive_key` (contexts `C_leaf`, `C_node`) on the category 1 row; the SHA-256 build selectable by a row field** (A.3, SPEC-152) | A-3, A.3 |
| salts and masks of a leaf proof | "the system's CSPRNG" | **a fresh 64-byte operating-system seed expanded with SHAKE256 by tag and counters, or caller-supplied entropy** (A-11, SPEC-153) | A-9, A-10 |

### The review's fixes (SPEC-146 to SPEC-155)

Applied to 0.4 before release, from the independent review `yugen-review/spec-0.4-review.md`
(M1 to M5, S1 to S9, notes N1 to N4) and the step 0.13 models' findings against 0.3.4
(`yugen-models` `docs/findings.md`: O-4, I-5, V-1).

1. **SPEC-146 (M1), STATEMENT (vectors).** Every 48-byte value compared and bound on all 48 bytes
   (normative line in §11.3); §3.1's "refused by its length" corrected (for `nkc`, `rho`,
   `reg-leaf` and the empty-body identifiers the 0.3 output is the 32-byte prefix of the 0.4 one;
   identifiers kept, reason in §3.1). 32 new T1 and 14 new T1b statement negatives at bytes 32 and
   47, `transfer-hash-binds-48`, `bundle.json` `leaf-binding`.
2. **SPEC-147 (M4, N1 to N3), STATEMENT, NODE.** The 32-byte statement layer: one side of a
   collision precomputable, `2^(256−k)` online with `2^k` stored, the `2^128` class of category 1
   soundness; a precomputed system A canary forgery is a pause switch at `2^128`, bounded by the
   pause rules (§13.2.1); `ACTIVATION_HEIGHT mod 16 = 0`; the selector rule above.
3. **SPEC-148 (M5, O-4), NODE.** The fee budget `Kf = floor(K × OUTFLOW_FEE_PERMILLE / 1000)` per
   window (provisional 1000), fee income above it to the canary reserve, host outputs scaled by
   `p / x`, `F_w` in the undo record; the extraction bound's `φ` term replaced by `Σ Kf`.
   `safety.json` moves to `"0.4"`: its extraction bounds change (`bound`; `bound_0_3_4` the old
   form), and `fee-outflow`, `fee-outflow-window`, `fee-outflow-trace` are new.
4. **SPEC-149 (I-5, V-1).** Text: R1 is sufficient; the region with the note counted reaches about
   `6.32 × RATCHET_C0`; the funded-note spend; SPEC-131's example at 21,000 YEC (2,550 against
   2,100; 1,550 under SPEC-131).
5. **SPEC-150 (S1).** Per-scheme consensus modes; request version bit 0 the scheme; the
   Falcon-1024 key path with a group (`falcon-seed-s` body 38 → 42); eight `prechecks.json`
   entries. Nothing changes at launch.
6. **SPEC-151 (S3).** §3.3 exhaustive; §17.7 the hybrid transport key, `transport-kem` `0x93`.
7. **SPEC-152 (S4), SPEC-153 (S5)** as in the table above.
8. **SPEC-154 (S6), NODE, WALLET.** The block hash byte for byte; §8.4 reorganisations.
9. **SPEC-155 (S8, S9, N4).** §18's sources re-read and cited (CFP §4.A.5 pp. 15 to 18; FIPS 204
   App. D.1, printed p. 54); `dep_sighash`'s level; selfish mining.
10. **`statement-theorem.md`** brought to 0.4 (M3); **Appendix A** at 0.4's layouts (M2: 344
   bytes and offset 296 in A.1's bundle programs, 44 words in A.2 and A.3, D-b's 64-byte salts
   marked superseded).

### Test status after the review's fixes

Vectors regenerated and identical, byte for byte, on `aarch64-apple-darwin`, `x86_64-apple-darwin`
(Rosetta 2) and `wasm32-wasip1` (Node); all 78 Rust tests pass on all three. Python checkers all
pass (2,360 values; 1,111 bundle and host-index values; 176 T1 and 36 T1b statement vectors, 23
prechecks, 17 Falcon coverage; 159 ML-KEM-1024 and ChaCha20-Poly1305 values against kyber-py).
Rule mutations: 70 of 70 caught (M52 to M70 new). Checker reverts: 59 of 59 detected (SPEC-146a to
f, SPEC-147, SPEC-148a to d, SPEC-150a/b, SPEC-151a/b, S7-dpf, S7-eb new; O-3b's text moved with
the bound).

### Statement and consensus (STATEMENT, NODE)

1. **SPEC-133: the binding set at 48 bytes**; output length per identifier (§3.1, §3.2); body
   lengths restated; `0x1f sig-1024`, `0x0a falcon-seed-s`, `0x2c node-b`, `0x91 dpf-prg`, `0x92
   dpf-out` new; reserved fixed/keyed body lengths 100, 304, 368.
2. **SPEC-134: `TREE_HASH`**, T1 and T1b, the choice open (F-2); SHA3-256 nodes retired.
3. **SPEC-135: fresh statements.** The transfer hash covers the anchor block hash (zero for canary
   claims); no anchor below `ACTIVATION_HEIGHT`; the bundle anchor entry is 129 bytes with the block
   hash, compared by B2. **The referee's "no circuit change" holds**: no constraint reads the
   transfer hash, P7 stays 64 bytes, computed by the verifier.
4. **SPEC-139: scheme `0x02` specified and refused**: flag bit 9, address flag bit 1, request
   version bit 0; single-scheme bundles (`SchemeMixed`).
5. **SPEC-140: `LEAF_RESERVE` 1,403,000** (A 704,152 + B 679,687 + 18,480), `LEAF_PROOF_FEE`
   140,300 (P4 of a leaf transfer +5,000 zatoshi).

### Encodings (all)

Transfer fixed part 200 → **232**; package 1,176/1,688 → **1,672/2,184** (field 1,674/2,186);
plaintext 72/584 → 88/600; associated data 38 → 54; full address 1,251 → **1,651** + hosts;
request 106 → **122**; exit reveal fixed part 2,107 → 3,083 (T1); anchor-table entry 65 → 129;
`dep_sighash` body 149 → 165; outgoing-tag slot 64 → 80, bucket 256 → 320; path record 2,560 →
3,840; mailbox entry 1,214/1,726 → 1,726/2,238.

### Wallet (WALLET)

SPEC-136 credit-once; SPEC-137 ML-KEM-1024 (and the hybrid transport); SPEC-138 seed entropy ≥
256 bits; SPEC-142 the DPF at 256-bit seeds with the PRG `H_dpf-prg`.

### Informative

SPEC-143 the profile per goal (§18); SPEC-145 capacity: 4,345 transfers a block at `W` = 4 MB
(5,290 under 0.3.4's figures by the same formula); 4,186,711 bytes restore 5,150; `W` unchanged.

### Test status of this release

Vectors regenerated and identical, byte for byte, on `aarch64-apple-darwin`, `x86_64-apple-darwin`
(Rosetta 2) and `wasm32-wasip1` (Node); all 75 Rust tests pass on all three. Python checkers all
pass (2,288 values; 975 bundle values; 166 statement vectors, 144 under T1 and 22 under T1b; 153
ML-KEM-1024 and ChaCha20-Poly1305 values against kyber-py). Rule mutations: 51 of 51 caught (M37
to M51 new for SPEC-133 to SPEC-140). Checker reverts: 42 of 42 detected (SPEC-133a/b, SPEC-134a/b,
SPEC-135a to c, SPEC-136, SPEC-137a/b, SPEC-138, SPEC-139, SPEC-140 new).

## 0.3.4

Applies the three defects the step 0.13 models found in the pool's safety rules (`yugen-models`
`docs/findings.md` at `57b2e08`: K-2, O-3, I-2), each as the models checked it clean
(SPEC-127 to SPEC-129); records finding I-3's incentive region as normative parameter
constraints and marks the safety parameters provisional pending calibration (SPEC-130); and
counts the unspent funded note in the measured over-claim, closing a masking the K-2 fix
opens (SPEC-131); and derives rule W4's leaf limits from the certified leaf rows, per system
(SPEC-132). All **NODE**.

### For the circuit teams

**No circuit statement changes.** C0 to C11, the witness, P1 to P9, every hash input and
encoding, the bundle statement, `bstmt` and every node digest are unchanged. A leaf transfer's
fee (P4) is larger by 20,300 zatoshi when it sets `LEAFFEE` (`LEAF_PROOF_FEE` 115,000 →
135,300): a value a wallet computes, not a constraint. Three files change: `safety.json`,
`bundle_rules.json` and `bundle.json` (its four `fee` vectors with `LEAFFEE` only; the other 70
entries in place and unchanged). The other 20 files, `statement.json` and `prechecks.json`
among them, are byte for byte as committed at 0.3.3 (SHA-256 unchanged against
`target/vectors-0.3.3.sha256`).

### Node rules (NODE)

1. **SPEC-127 (K-2), §13.3.2, Theorem V′.** At activation `B = CANARY_VALUE`: the activation
   block appends `cm*` and deposits its value from the activation funding. Theorem V′ reads
   `Σ S = B − X` (`X`: exits accepted but not yet released; in frozen mode, until the settlement
   pays, every claim that is not a note). Under 0.3.3 a forger who spent only the funded note
   cost the honest holders up to `CANARY_VALUE`. Honest deposits now reach `cap − CANARY_VALUE`
   while the note is unspent (§13.3.6).
2. **SPEC-128 (O-3), §13.3.5.** The extraction bound counts the block that holds the freezing
   transaction (`Ks` over `W(a, E+1)`, `E_m = min(E+1, E''+1)` with `E''` the last creation
   height whose maturity ends at or before `E`) and SPEC-107's exempt withdrawal. Text only for
   nodes (the bound is not checked by a node); `yugen-ref` `extraction_bound` changes its
   signature (`e_last: Option<u32>`, `funded_fired: bool`).
3. **SPEC-129 (I-2), §13.3.9.** The settlement bounty is `max(0, min(Bc, A) − λ·O)`: capped by
   its sources, then netted. 0.3.3 netted first.
4. **SPEC-131, §13.3.4, §13.3.9.** `O = max(0, V + CANARY_VALUE × u − B_f)`, `u = 1` while
   `nf*` is unspent. Found applying SPEC-127, **not model-checked**.
5. **SPEC-130 (I-3), §13.3.1.** Incentive constraints R1 `Q(N) ≤ D`, R2 `L = 0` or
   `E − n ≥ A + L`, R3 `λ ≥ 1`, normative for a release's stated horizon `N_d` and pool
   fraction `β`. The provisional values meet them for one window only, with the pool at least
   31 % full (beyond caps of about `1.6 × RATCHET_C0`) and caps up to about `4.79 ×
   RATCHET_C0`; no setting covers every horizon; the reserve must grow with the cap. The
   calibration point the models checked is an informative example only.

6. **SPEC-132, §2, §7.9, §16.2: W4 derived from the leaf rows.** New parameters
   `LEAF_PROOF_MAX_A` = 692,504 and `LEAF_PROOF_MAX_B` = 642,560 (provisional, restated when the
   security profile's rows are fixed) bound each leaf proof of that system;
   `LEAF_RESERVE = ceil((LEAF_PROOF_MAX_A + LEAF_PROOF_MAX_B + LEAF_BYTES_RESERVE) / 1000) ×
   1000` = 1,353,000 (was the constant 1,150,000, below every real leaf: 1,201,476, 1,293,640
   and about 1,352,520 bytes measured with their transactions); `LEAF_PROOF_FEE` follows
   (135,300); W5 leaves bundles 2,647,000 of weight (was 2,850,000). Single-system canary
   claims are bounded by their own system's limit. The other weight constants, checked for the
   same staleness: W1's `PROOF_BYTES_MAX` (1,835,008) holds every category-1 node proof as
   built and estimated (largest 875,309, system A) and fails only a category-5 profile; W2's
   `BLOCK_BYTES_MAX` and W3's `W` are chain limits, not proof sizes; W5 is derived from W3 and
   W4 and follows; `LEAF_BYTES_RESERVE` (17,456) is right for ML-KEM-768 packages and becomes
   stale if a profile moves packages to ML-KEM-1024, so it is marked "restated with the package
   sizes". The specification states no transfers-per-block figure; none is recomputed.

### Vectors (`safety.json`, `spec_version` `"0.3.4"`)

- Changed in place, because the rule changed: one `bounty-shares` vector (claims `[9]`, over-claim
  3, available 2: paid 2 under 0.3.3, 0 now) and the four `extraction-bound` vectors (bound over
  `W(a, E+1)`; new fields `e_last_matured`, `funded_note_fired`, `bound_0_3_3`). The other 138 of
  0.3.3's 143 vectors are unchanged and in place.
- Appended (40): `funded-note-firing` ×8 (the K-2 double-payment trace, under 0.3.3 and 0.3.4,
  Alice senior or junior, the forger claiming or not), `extraction-bound` ×2 (funded note
  fired), `extraction-trace` ×2 (the O-3 same-block freeze, and a maturity ending in the
  freezing block; both attain the 0.3.4 bound, both exceed the 0.3.3 form), `bounty-netting-trace`
  ×5 (the I-2 trace at cap `2 × RATCHET_C0`, where steal-then-fire beats firing at once under
  0.3.3 and not under 0.3.4, and one at `RATCHET_C0` where both agree), `settlement` ×1 (sources
  short of the bounty claims: 5 under 0.3.3, 1 now), `over-claim` ×5 and `canary-value-masking`
  ×3 (SPEC-131), `incentive-region` ×14 (I-3 at the provisional values and the calibrated
  example; each agrees with `yugen-models` `models/horizon.py` `region()`).

### Vectors (`bundle_rules.json`, `bundle.json`, `spec_version` `"0.3.4"`)

- `bundle_rules.json`: ten `weight` vectors change in place because they are written from
  `LEAF_RESERVE` or had to stay within the smaller W5 (four bundles' proofs from 400,000 to
  300,000 bytes, one bundle from 1,000,000 to 800,000 bytes); every result is as at 0.3.3.
  Appended: `leaf-size` ×10 (the largest leaf transfer alone and beside bundles at W5's limit
  passes; one byte more in the system A proof, the system B proof or the transaction bytes
  fails; the two measured pairs pass; single-system claims at their limits; each with
  `result_0_3_3`, `LeafWeight` for every real-size leaf under the 0.3.3 constant).
- `bundle.json`: the four `fee` vectors with `LEAFFEE` (fee + 20,300).

### Tools

`tools/rule_mutations.py` gains M34 to M36 (SPEC-132: the 0.3.3 constant, no per-proof limit,
a B claim bounded by A's limit) and M26 to M33 (each fix put back: K-2, O-3 three ways, I-2 in the
settlement and in the payoff, SPEC-131, I-3); M17 follows the 0.3.4 bounty order.
`tools/checker_reverts.py` gains K-2, O-3a to O-3c, I-2a to I-2c, SPEC-131 and I-3; the O-2 and
I-1 reverts follow the new text; SPEC-132a and SPEC-132b put the 0.3.3 constant back and drop
the per-proof limits in `check_bundle.py`. `spec/check_vectors.py` recomputes every new kind and replays
the O-3 traces through the outflow classification.

## 0.3.3

Pins the byte order of the exit-registry comparison in C11 and adds the mode-1 vectors that hold
circuits to it (SPEC-112); adopts the two proof teams' findings on the mode-1 text (SPEC-113 to
SPEC-119); brings Appendix A up to the proof systems as built and records the lead agent's
decisions of 2026-11-19, those not yet built as binding from the release that builds them
(SPEC-120 to SPEC-125); vector files keep the version that last changed them (SPEC-126). Marked
**STATEMENT** for the new vectors only: no constraint, witness value, public input, hash input,
encoding, node digest or `bstmt` changes, and no circuit that already compares big-endian
changes.

### For the circuit teams: what affects circuits

1. **C11 byte order (SPEC-112): affects any circuit that does not compare big-endian.** `lo_i <
   t_i < hi_i` compares the 32-byte strings as they stand, byte 0 most significant (lexicographic
   order of the bytes); `H_reg-leaf` absorbs `lo_i`, `hi_i` unreversed. The 0.3.2 text already
   said "big-endian"; 0.3.3 says what that means for the bytes and adds vectors that fail any
   other reading. **System A** (`W::less_than`, subtraction with borrow from byte 31 up) and
   **system B** (`be_limbs`, `lt_limbs`) both compare big-endian as built: **neither changes**.
   Both MUST run the thirteen new vectors (below); system A's `tests/wallet1_registry.rs` already
   tests the same property over `registry.json`.
2. **New statement vectors (STATEMENT).** `statement.json` gains thirteen mode-1 vectors at its
   end; the 131 vectors before them are byte for byte unchanged. `recovery-registry-tags-between-entries`
   (`ok`) and, for `k` = 1, 2, `recovery-registry-tag-equals-entry-as-hi-k`,
   `-tag-equals-entry-as-lo-k`, `-first-leaf-below-tag-k`, `-last-leaf-above-tag-k`,
   `-wrong-neighbour-pair-k`, `-bounds-hold-little-endian-only-k` (each C11.k). They spend shape 6's two
   notes to two change outputs over a registry of eight entries; their public inputs differ from
   `valid-shape-6` in `cm_1`, `cm_2`, `reg_root` and `m`. `prechecks.json` is unchanged. Each
   vector's trace shape is that of the other mode-1 vectors (no data-dependent control flow).
3. **Permitted, not required (SPEC-118, SPEC-119).** A circuit MAY evaluate constraints in any
   order (labels are the reference's), and MAY drop `rkh_i` in mode 1 and use `H_rk(rk_i)` in
   C4; a circuit that does so refuses `auth-mode-1-without-recovery-keys` at C4 instead of C10.1.
4. **Appendix A, binding from the release that builds them (SPEC-121, SPEC-122, SPEC-123).**
   These change each system's transcript, proof format and verifying keys when built, and
   nothing in C0 to C11 or in the bundle statement:
   - spBCS transcript (A.3): both systems, every proof, leaf and node; part tags `0x10`–`0x13`
     (A), `0x20`–`0x23` (B); 64-byte proof salt in every challenge input and stream point;
     write-back; one opened leaf per distinct position (system A's proof format changes). The
     in-circuit verifiers of the sub-bundle and merge circuits follow (tasks T-1, T-2 of
     `yugen-proofs/docs/qrom-compilation.md`).
   - 64-byte leaf salts on every tree of a leaf proof (A-10): system A `leaf_salt_words = 8` on
     rows 6 and 8, system B `salt_bits = 512` on its zero-knowledge leaf row; the sub-bundle
     circuits' leaf-hash gadgets take the longer salt. Node proofs: no leaf salt.
   - Consensus accepts zero-knowledge leaf proofs only (A-8): system A's sub-bundle program for
     leaf row 8 (task N-5) must build first.
5. **Appendix A, normative now (SPEC-120, SPEC-124, SPEC-125): no circuit change; they record
   what is built.** Identifiers per `(system, kind, mode, leaf row)` (A-4), the verifier takes
   the mode from consensus and refuses the other mode's leaf program or keys first; system A's
   mode-1 leaf program and tag as built, consensus rows 7, 8 (leaf) and 9 (node) with
   query counts by shape at the true rate (A-7); system B's identifier label version 2 with the
   whole row, and its consensus row: category 1, 184 queries at rate 1/8. A verifier crate that
   hard-codes `(system, kind, mode)` keys MUST key them by the leaf row as well.

### What does not affect circuits

- SPEC-113 (§11.5, the mode-1 prover's inputs), SPEC-114 (§11.2, `h` in mode 1), SPEC-115 (C11
  needs no `lo < hi` and no tag-range constraint), SPEC-116 (§14, `rpos` has no base-4 form),
  SPEC-117 (§13.1.4 sizing counts 40 levels for both spends in a circuit): text only, each
  stating what both teams' circuits already do.
- SPEC-126: `spec_version` in a vector file is the version that last changed it. `statement.json`
  says `"0.3.3"`; the other 22 files say `"0.3.2"` and are byte for byte as committed at 0.3.2
  (SHA-256 of each listed in the release commit message).
- Node, wallet and host rules: unchanged.

### Tools

`tools/rule_mutations.py` gains M23 (C11 little-endian), M24 (range leaf over reversed bounds),
M25 (non-strict comparison); `tools/checker_reverts.py` gains SPEC-112a (little-endian C11 in
the Python checker) and SPEC-112b (reversed bounds in `H_reg-leaf`), and now counts every
`MISMATCH` line. Both misreadings pass all 131 statement vectors of 0.3.2 and fail the 0.3.3
file.

## 0.3.2

The bundle statement gains a proof-count cell bounded by `MAX_TREE_PROOFS`, for which both
proof systems' parameter rows are certified (SPEC-109); Appendix A records each proof system's
binding of a leaf's public inputs and verifying key and registers its hash calls in §3.3
(SPEC-110); plan step references corrected (SPEC-111). Marked **STATEMENT** for the bundle
statement only: C0 to C11 and every leaf public input are unchanged.

### What leaf-circuit authors must change

**Nothing.** C0 to C11, the witness, the Falcon constraints, P1 to P9, `H_transfer`,
`H_leaf-pi` and the 281 bytes of `pi` are unchanged. Appendix A records the leaf bindings as
built (system A's `E_A`, 308 bytes with the tag `"YugenProofA-wallet-mode0-v0"`; system B's 36
public words and `StatementId`); both already satisfy A-1 and A-3. The one requirement on work
not yet done: system A's mode-1 leaf program (step 0.12) uses the same layout with the 27-byte
tag `"YugenProofA-wallet-mode1-v0"` (§3.2 reserves the length for 27-byte tags), and system B
adds any category-1 row parameter that the library does not derive from the pin, the rate and
the security bits to its `id` under a new label version. `statement.json`, `prechecks.json`,
`transfer.json` and `falcon*.json` change only in `spec_version`.

### What bundle-circuit authors must change (STATEMENT, SPEC-109)

The node digest has a sixth cell. Exactly:

1. **`H_bundle-node` input.** The body is 72 bytes, not 68: `depth(1) || auth_mode(1) ||
   LE16(count) || content(32) || attr(32) || LE32(proofs)`. The new cell is appended at offset
   68 (absorbed offset 72, after the 4-byte frame); every other cell keeps its offset. The
   absorbed input is 76 bytes, still one Keccak-f: the padding moves from byte 72 to byte 76
   (`1f` at 76, `80` at 135).
2. **BC-2 (sub-bundle).** `proofs = 1 + n`, `n` the sub-bundle's leaf count (a sub-bundle of
   one leaf: 2; of 16: 17).
3. **BC-3 (merge, per child).** The child's cells are six: take `proofs_c` with the other five,
   recompute the child's digest over all six, verify the child's proof for it, and enforce
   `proofs_c < 2^17`.
4. **BC-4 (merge).** `proofs = 1 + proofs_1 + … + proofs_k`, an integer written as `LE32`.
5. **BC-5.** A proof count is never taken from a verified proof. No circuit needs to enforce
   `MAX_TREE_PROOFS` (the node refuses the root); a circuit MAY refuse a `proofs` above it.
6. **BC-1 and the leaf side of a sub-bundle**: unchanged (A-2 restates what BC-1 already does).
7. **System A's wrapper.** `D` inside `statement_sub` / `statement_merge` is the new digest;
   the wrapper's layout is unchanged and is now recorded in Appendix A.1.
8. **Parameter rows.** The tree-wide target counts `MAX_TREE_PROOFS` = 20,000 proofs (both
   systems; the rows of `yugen-proof-a/docs/parameters.md` §2.1 were computed for at most
   18,700): recompute the rows' query counts for 20,000 and record the certification.

Vectors: in `bundle.json` every node digest, every `bstmt` (the twelve bundles, the ten
`statement-differs` vectors and the four `recursion-canary` vectors) changes; `pi_bytes` and
`lpi` do not. Each bundle and each entry of `nodes_preorder` has a new field `proofs`. In
`hash.json` the `bundle-node` vector's body is 72 bytes and its output changes.

### NODE

- **SPEC-109 (§15.2, rule B1).** After the transfer total the node refuses a tree whose root
  proof count exceeds `MAX_TREE_PROOFS` (20,000); error `Proofs`. A full tree of `2^14` leaves
  in sub-bundles of 8 holds at most 18,705 proofs and is accepted; the most within the transfer
  total, 20,753 (4,096 sub-bundles of 4), is refused. Vectors: `bundle.json` kind
  `tree-limits` (eight trees: 18,569, 18,705, 20,000 twice, 20,001, 20,753, and two one-leaf
  trees) and the decode rejection `more-than-max-tree-proofs`.
- **Vector correction.** The decode rejection `more-than-16384-transfers` held 4,097 transfers
  in 0.3.1 and was refused only as `Truncated`; it now holds 16,385 and is refused as
  `Transfers`. The rule itself was right (`tests/bundle.rs` tested it).

### Specification text

- **SPEC-110 (§3.2, §3.3, §11.1, Appendix A).** Appendix A (normative): rules A-1 to A-6 and
  each system's bindings byte for byte. §3.3 gains three classes (system A Keccak-256, system A
  unframed SHAKE256, system B SHA-256) and the argument for each: Keccak-256 is separated from
  every framed and tree-node call by the padding domain (it adds no domain bits), so system A's
  unframed wrapper is registered, not framed; the leaf hash is separated by length and content
  and §3.2 reserves the body length 304 for it. §3.2 drops the sentence forbidding body lengths
  129 and 65, which `fill` (keyed, 65) contradicted and the separation never used. System A's
  row 0 is never a consensus row (its IV does not bind the row).
- **SPEC-111.** Plan step references checked against the plan (steps 0.1 to 0.15, P0, P1a, P1b,
  P3, P4, no P2): the models of 0.3.1 are step 0.13 (header and the 0.3.1 entry below said
  0.7); the reference's comments on the exit and safety parameters name step 1.7 and phase P3;
  §15.9 names the plan's §7 and §5 and steps 1.6, 2.3 and 2.4. Every other reference was
  already consistent.

### Vectors and checks

23 files, `spec_version` `"0.3.2"`. Changed content: `bundle.json` (node digests, `bstmt`,
`proofs` fields, eight `tree-limits` vectors, one decode rejection added, one corrected),
`hash.json` (the `bundle-node` vector). Reference: `Node::proofs`, `check_tree`, `decode_tree`,
`encode_tree`, `BundleError::Proofs`, `MAX_TREE_PROOFS`. New tests:
`the_proof_count_is_bounded_by_max_tree_proofs`, `the_proof_count_is_leaves_plus_nodes`
(property), `registry_reserves_the_proof_system_length`; `the_depth_cell_is_the_merge_level`
rewritten for the six cells. `check_bundle.py` recomputes every proof count, the new digests
and the tree limits; `check_vectors.py` checks the reserved length and the 72-byte body.
`tools/rule_mutations.py` M21, M22 and `tools/checker_reverts.py` SPEC-109 break the new rule
and are caught.

## 0.3.1

The eleven findings of the step 0.13 models against version 0.3 (`yugen-models/docs/findings.md`,
"Findings against yugen-spec version 0.3"), each adopted as the fix that checks clean in both
model checkers, and the lead architect's incentive rule for I-1. Decisions SPEC-96 to SPEC-108.
Every change is a node rule or a wallet rule.

### What leaf-circuit authors must change

**Nothing.** C0 to C11, the witness, the Falcon constraints, every hash layout, `H_transfer`
and every public input are unchanged. `statement.json`, `prechecks.json`, `transfer.json` and
`falcon*.json` change only in `spec_version`.

### What bundle-circuit authors must change

**Nothing.** BC-1 to BC-5, `H_leaf-pi`, `H_bundle-node` and the recursion canary statement
are unchanged. In `bundle.json` the four `recursion-canary` vectors have a new sample `vout`
(its amount is now `BOUNTY_AT_CLAIM`, which the claim rules allow), so their `pi_bytes`, `lpi`
and `bstmt` have new values; they stay statements with no satisfying assignment (C0 fails),
and a circuit runs them as before.

### NODE

Each entry names the finding, the rule, and the vector that an implementation of the 0.3 rule
gets wrong (`tools/checker_reverts.py` puts each 0.3 rule back into the Python checkers and
shows the vectors fail; `tools/rule_mutations.py` does the same in the reference).

- **B-1, SPEC-96 (§13.3.2, §13.3.5).** A queued withdrawal is debited from `B` once, when it is
  applied; serving it counts it to `G` and starts its maturity and leaves `B` alone. Circuits:
  none. Vector: `bundle_rules.json` `block-sequence` `queued-withdrawal-is-debited-once`.
- **B-2, SPEC-97 (§13.3.2, §13.3.8).** Frozen-mode entry credits `B` with every voided output
  and queue entry, so `B_f` backs the claims voiding makes. Circuits: none. Vector:
  `voiding-credits-the-pool`.
- **B-3, SPEC-98 (§13.3.2, §15.6 B9).** Every block's undo record holds `G`, `I` and the window
  before the block, not only a bundle's. Circuits: none. Vector:
  `window-totals-restored-on-disconnect` (and the `undo` field of every block step).
- **B-4, SPEC-99 (§13.3.5, §15.6 B6, §13.1.3 X1).** A withdrawal with `vb_out > K` is invalid
  (in a bundle a failure, checked before the skip rules); in normal mode a reveal with `v > K`
  is invalid. Circuits: none (`vb_out` is a public input the node already has). Vectors:
  `withdrawal-above-the-window-cap-is-invalid`; `exit_rules.json`
  `reveal-above-the-window-cap-in-normal-mode`, `no-window-cap-in-frozen-mode`.
- **O-1, SPEC-100 (§13.1.3 X8, §13.3.5).** A released exit claim in normal mode is a
  withdrawal: it debits `B` and is queued, immediate or maturing, and voided at a freeze.
  Circuits: none. Vector: `released-exit-claim-is-a-withdrawal`.
- **O-2, SPEC-101 (§13.3.5).** The extraction bound is a sum per window. Text only. Vector:
  `safety.json` kind `extraction-bound` (bound and the 0.3 form side by side).
- **K-1, SPEC-102 (§13.2.1, §13.3.4, §13.3.7, §13.3.8).** A single-system claim accepted while
  the other system's break stands freezes the pool. Circuits: none. Vector: `safety.json` kind
  `system-canaries`.
- **X-4, SPEC-103 (§13.1.3 X8).** A claim is held only by same-tag commits earlier than both
  its commit and the address's registry position; the entry's position rule (earliest commit
  of a reveal with the registered payout) is now written as the reference computed it.
  Circuits: none. Vectors: `exit_rules.json`
  `public-tag-commit-after-the-registry-entry-does-not-hold`,
  `registry-position-lowered-by-an-earlier-commit-of-the-same-payout`.
- **W-1, W-2, SPEC-104 (§16.2).** `LEAF_BYTES_RESERVE` (17,456): W4 bounds a leaf
  transaction's bytes by it, W5 bounds the bytes of bundles and recursion claims by
  `BLOCK_BYTES_MAX − LEAF_BYTES_RESERVE`; recursion claims count under W5, not W4. New errors
  `LeafBytes`, `BundleBytes`. Circuits: none (but a prover's proof sizes are unaffected: no
  limit on a proof changed). Vectors: `bundle_rules.json` `weight` from
  `bundles-take-the-leaf-byte-room` to `recursion-claim-takes-bundles-over-the-limit`.
- **I-1, SPEC-105 (§13.2, §13.2.1, §13.2.2, §13.3.1, §13.3.4, §13.3.9).** A canary claim pays at
  most `BOUNTY_AT_CLAIM` (1 YEC) at its transaction; the rest of the entitlement is paid at the
  settlement net of `λ = BOUNTY_NET_LAMBDA = 2` times the measured over-claim, from the
  canary-root output's rest, the reserve's free part, then the pool remainder. §13.3.4 states
  the inequality (`T + now + max(0, E − now − 2T) < E` for every `0 < T < E − now`), what the
  over-claim measures, and what can hide theft from it. The claim rules' upper bound on
  `value_balance` (or the recursion claim's `vout`) is now `BOUNTY_AT_CLAIM`. Circuits: none
  (P5 of a claim is a public input; its range is a node rule). Vectors: `safety.json` kinds
  `bounty` (field `at_claim` replaces `bounty_output`, `claimed`), `bounty-shares` (fields
  `lambda`, `available`), `bounty-incentive` (new), `settlement` (fields `bounty_claims`,
  `outside`, `lambda`, `rest`, `over_claim`; `bounty` is now a list).
- **SPEC-106 (§13.3.3, §13.3.4).** The canary reserve: `CANARY_RESERVE_INIT` (`RATCHET_C0 /
  10`) replaces the four bounty outputs `CANARY_SYSTEM_BOUNTY` and `CANARY_RECURSION_BOUNTY`;
  it accrues `CANARY_RESERVE_PERMILLE` (20) of every block's applied Yugen fees, which the
  coinbase therefore does not receive; it keeps `BOUNTY_AT_CLAIM` back per unfired pausing
  canary. Circuits: none. Vector: `safety.json` kind `canary-reserve`.
- **SPEC-107 (§13.3.4), found while applying I-1.** The funded canary note's spend withdraws
  exactly `BOUNTY_AT_CLAIM`, the only exempt amount (0.3 accepted any `vb_out ≥ CANARY_VALUE`,
  the whole pool included, exempt from every limit). Circuits: none. Vector: `safety.json` kind
  `funded-note-withdrawal`.

Parameters: new `BOUNTY_AT_CLAIM`, `BOUNTY_NET_LAMBDA`, `CANARY_RESERVE_INIT`,
`CANARY_RESERVE_PERMILLE`, `LEAF_BYTES_RESERVE`; removed `CANARY_SYSTEM_BOUNTY`,
`CANARY_RECURSION_BOUNTY`; new release constraints in §13.3.1.

### WALLET

- **SPEC-108 (§17.4).** On a small network a sender writes the package bucket at a width `b`
  derived from the on-chain packages of epoch `e − 2` (`2^b × PKG_BUCKET_FLOOR ×
  PKG_PACKAGES_PER_ADDRESS ≤ P`), the bucket's first `b` bits followed by zeros; a receiver
  fetches its bucket at every width. The leak is stated per package and per known address.
  Nodes and circuits: none (any value below `2^PKG_BUCKET_BITS` was already valid). Vectors:
  `host_index.json` kinds `package-bucket-width`, `package-bucket-narrow`.
- A wallet splits a withdrawal above `K`, and splits a note above `K` by a transfer before
  exiting it in normal mode (SPEC-99).

### Vectors and checks

23 files, `spec_version` `"0.3.1"`. Changed content: `bundle_rules.json` (36 → 48 vectors: five
block sequences, seven weight vectors), `exit_rules.json` (14 → 22), `safety.json` (112 → 143),
`host_index.json` (28 → 40), `bundle.json` (the four recursion-canary vectors). Reference:
new module `block.rs` (queue service, leaf transfers, released claims, voiding, block undo);
`safety.rs` (bounty, reserve, system canaries, extraction bound, weight); `exit.rs` (X1 cap,
X8 limit). New property tests in `tests/bundle.rs`: `block_rules`,
`steal_then_fire_never_beats_firing_at_once`, `canary_reserve_keeps_the_claims_back`,
`both_systems_shown_broken_freeze`, `a_recursion_claim_always_fits`; `bundles_never_crowd_out_a_leaf`
now asserts that a valid leaf always fits (in 0.3 it allowed `BlockBytes`). New tools:
`tools/rule_mutations.py` (20 mutations, every one caught: M1 to M7 break 0.3 bundle and queue
rules, M7 being the queued-withdrawal mutation that did not compile in the 0.3 pass, now
"a queued withdrawal's outputs are spendable at once", caught by `regenerated_vectors_match_committed_files_byte_for_byte` (vector
`withdrawals-immediate-maturing-queued`); M8 to M20 revert each 0.3.1 rule)
and `tools/checker_reverts.py` (15 reverts of the Python checkers, every one fails on the
committed vectors).

## 0.3

The bundle (§15), fees and weight (§16), the 0.3 safety-rule changes (§13.2.1, §13.2.2,
§13.3) and the host indexes (§17). Decisions SPEC-71 to SPEC-95.

### What leaf-circuit authors must change

**Nothing in either circuit.** C0 to C11, the witness, the Falcon constraints and every hash
layout of the statement are unchanged, and `H_transfer` is unchanged. What moves is values the
verifier supplies:

- P4 (`fee`) is `BASE_FEE × 2^fee_class + LEAF_PROOF_FEE` when the transfer has flag
  `LEAFFEE` (SPEC-81). A circuit that takes `fee` as a 64-bit public input needs no change; one
  that hard-codes the four ladder values must stop.
- P1 may be `root_A` or `root_B` (single-system canary claims, SPEC-85); to a circuit these
  are roots like any other.
- Vectors: `statement.json` and `prechecks.json` are unchanged except `spec_version` and the
  three shapes with an on-chain package (1, 2 and 7, and the negatives derived from them):
  their package field gained the 2-byte bucket (SPEC-92), so their transfer hash and P7 (`m`)
  have new values. `transfer.json`: the same three shapes; the `unknown-flag` rejections now
  use bits 9 and 15; new rejections `two-canary-flags` and `package-bucket-above-its-width`.

### What bundle-circuit authors must implement (STATEMENT, bundle)

1. The leaf public-input digest: `lpi = H_leaf-pi(pi)` over the 281 bytes of §15.3, in place
   of each prototype's own entry hash (system A: SHAKE256 of its own byte order; system B: a
   transcript over 20 field words).
2. The node digest `H_bundle-node(depth || auth_mode || LE16(count) || content || attr)` with
   `content = Hvar_bundle-list(lpi…)` and `attr = host_rec` in a sub-bundle, and
   `content = Hvar_bundle-kids(D…)`, `attr = 0` in a merge; framed SHAKE256, not Keccak-256
   and not a transcript. The public input of every bundle and merge proof is this digest.
3. BC-1: per leaf PC-1 against the node's mode cell, PC-2, and the leaf verifier on exactly
   the hashed public inputs; 1 to 16 leaves per sub-bundle.
4. BC-3 and BC-4: per child, recompute its digest from its five cells, verify its proof,
   equal mode, `depth_c ≤ 2`, own depth `1 + max`; 1 to 16 children; three merge levels and
   no fourth; a merge adds no host record.
5. The host record enters a sub-bundle as the opaque 32-byte `host_rec`; shares are in
   permille and capped by consensus, not by the circuit (system A: basis points and the
   in-circuit cap go; counts stay, as the `count` cell).
6. Negative vectors to refuse: `bundle.json` kind `statement-differs` (a proof of the base
   statement must not verify for any of them), `prechecks.json` as before, and the recursion
   canary statements (`recursion-canary`), which must have no satisfying assignment.

### NODE

- §15: bundle encoding, anchor table, tree limits (16, 16, three levels, 16,384), evaluation
  order B0 to B9, skip rule S1 to S3, zero-applied rule, value balances with deposit
  signatures, undo data (SPEC-72 to SPEC-80). The 0.2.2 rule that a bundled transfer has no
  transparent part is removed.
- §16: fees with `LEAFFEE`; weight rules W1 to W5 with `LEAF_RESERVE` (SPEC-81, SPEC-82).
- §13.3.3: host fees by sub-bundle record; ranges must be ascending, disjoint and complete;
  `HOST_ENTRIES_MAX` removed; the coinbase rule (SPEC-76).
- §13.3.5: `K` and `Ks` are fractions of `cap` at the window's first height; `OUTFLOW_CAP`
  and `OUTFLOW_IMMEDIATE` are replaced by `OUTFLOW_CAP_PERMILLE` and
  `OUTFLOW_IMMEDIATE_PERMILLE` (SPEC-83).
- §13.2.1, §13.2.2, §13.3.4, §13.3.7, §13.3.9, §13.3.11: single-system canaries (canary
  pause), recursion canaries (bundle-only halt), bounties as a share of the pool with bounty
  claims settled net of the over-claim; `CANARY_SETTLEMENT_BOUNTY` is replaced by the bounty
  parameters (SPEC-84 to SPEC-87).
- §7.1: flags `LEAFFEE`, `CANARY_A`, `CANARY_B`; at most one canary flag; package fields of
  1,178 and 1,690 bytes with a bucket below `2^PKG_BUCKET_BITS` (SPEC-81, SPEC-85, SPEC-92).
- Registry: `0x28` to `0x2b`, `0x80` to `0x89`, `0x90`.

### WALLET

- A wallet sets `LEAFFEE` for the leaf route; computes `pkg_bucket` for an on-chain package;
  signs deposit inputs of a transfer meant for a bundle with `dep_sighash` (§15.5).
- §17: the host-index records wallets read (SPEC-90 to SPEC-95).

### Vectors and checks

23 files. New: `bundle.json`, `bundle_rules.json`, `host_index.json`. `safety.json`: new
kinds `outflow-caps`, `host-ranges`, `bounty`, `bounty-shares`, `canary-pause`; `host-fees`
rewritten for the complete-cover rule. `canary.json`: a second entry with `root_A`, `root_B`,
`root_R`. New checker `spec/check_bundle.py`; new tests `yugen-ref/tests/bundle.rs`.

## 0.2.2

**No constraint changes form; no existing vector value changes.** Clarifications from the two
circuits' implementation of mode 0 (findings S-1 to S-5 and system A's table-coverage finding),
new vectors, and two new vector files. Every existing vector keeps its values; the only edits
to existing bytes are `spec_version` (now `"0.2.2"`) and new fields (`layer`,
`encodable_siblings`) on 14 existing statement vectors; `statement.json` grows from 96 to 131 vectors. Each change says whether a circuit
author has to change anything.

### STATEMENT (scope only): SPEC-64, one witness per mode (finding S-2)

- §11.2 lists, for every witness value, the modes in which it exists. Registry values (`rk_i`,
  `lo_i`, `hi_i`, `rpos_i`, `rpath_i`) exist in mode 1 only; `r` and `s2` in mode 0 only.
- C2: the bound `rpos_i < 2^40` applies in mode 1 only (to both spends, real or dummy).
- **Circuit author: no change** for a mode-0 circuit that already has no `rpos` (system B's
  layout). A mode-0 circuit that range-checks a registry position MAY drop that check and the
  witness value. Mode-1 circuits: no change.
- New vectors: `mode-0-registry-values-are-not-witness` (ok; a 0.2.1 evaluator gives C2),
  `recovery-dummy-1-unused-registry-is-free`, `recovery-dummy-2-unused-registry-is-free` (ok).
  The reference and `check_statement.py` evaluate the `rpos` bound in mode 1 only; no stored
  verdict changed.

### VECTORS: SPEC-65, a negative vector for every constraint in every mode (finding S-3)

- C8 in mode 0: `pk-non-canonical-coefficient-12289-mode-0` and `-16383-mode-0` (the smallest
  and the largest 14-bit value above `q − 1`).
- Mode 1 gains two valid bases with a dummy spend (`recovery-valid-note-and-dummy`,
  `recovery-valid-dummy-and-note`) and negatives for C1, C2, C3.1, C3.2, C4.1, C4.2, C5.1,
  C5.2, C6.1, C6.2, C7 (`recovery-…`); mode 0 gains `dummy-1-with-value` (C3.1) and
  `dummy-1-declared-real` (C4.1).
- Test `every_constraint_has_a_negative_vector_in_each_mode`: C0 to C8 in both modes, C9.F3 and
  C9.F5 in mode 0, C10.1 to C11.2 in mode 1.
- **Circuit author: no change to the circuit; run the new vectors.**

### VECTORS: SPEC-66, representation layer and encodable siblings (finding S-4)

- Statement vectors carry `layer`: `"representation"` (a value some minimal witness
  representation cannot hold: `v+2^64`, `pos-2^40`, `rpos-2^40`, `is-dummy-2`, `s2 = 2048`,
  `s2 = −2048`) or `"precheck"` (`auth-mode-2`, the two `same-note-spent-twice` vectors). A
  representation vector names `encodable_siblings` at the same constraint's boundary. §14 lists
  the minimal representations and the rule: refuse in the decoder if the value has no encoding,
  else by the recorded constraint.
- New encodable boundary vectors: `boundary-max-value-and-positions-1`/`-2` (ok:
  `v = w = 2^64 − 1`, `pos = 2^40 − 1` and `pos = 0` for real spends),
  `boundary-balance-wraps-mod-2^64` (C7: the balance holds modulo 2^64 only),
  `boundary-mode-1-registry-positions` (ok: `rpos = 2^40 − 1` and 0), `sig-s2-2047`,
  `sig-s2-minus-2047` (C9.F5), `sig-s2-minus-2048` (C9.F3).
- **Circuit author: no change to the circuit.** A circuit that refuses a representation vector
  in its decoder records that it does so; the encodable siblings MUST pass through its
  constraints with the recorded verdict.

### STATEMENT (verifier rule): SPEC-67, public-input prechecks for every verifier

- §11.1.1: PC-1 (P8 is the consensus mode and selects the circuit) and PC-2 (C0) are made by
  every verifier of a leaf proof, normatively including a bundle (recursion) circuit, which
  enforces them as constraints with the mode taken from its own public inputs, and verifies
  each leaf proof against that mode's key. §7.9 rule 6 and the canary rule refer to them.
- New file `vectors/prechecks.json` (15 entries): the ten valid shapes at their mode (accept),
  `same-note-spent-twice` and `-recovery` (C0), `mode-0-proof-where-consensus-is-mode-1`,
  `mode-1-proof-where-consensus-is-mode-0`, `auth-mode-2` (P8). Four of the refused entries
  satisfy C1 to C11, so only the precheck stops them.
- **Leaf circuit author: no change.** **Bundle circuit author (step 0.5): MUST implement PC-1
  and PC-2** and refuse every non-`accept` entry of `prechecks.json`. **Node: no change**
  (rules 3 and 6 already made both checks; now stated as one list).

### TEXT: SPEC-68, F4's canonical `c` and the bound on `k` (finding S-5)

- Canonical `c` is immaterial: F4 depends on `c` only modulo q, so any representative below
  61445 (`t_u` itself) may be used. `|k| < 2^20` is implied (`|k| ≤ 1,047,984` from the other
  bounds). F4 cannot fail on its own (the reference has no `C9.F4` label).
- **Circuit author: no change required.** A circuit evaluating F4 over the integers MAY drop a
  separate check on `k`; a circuit evaluating F4 in a field MUST keep a bound on `k`.

### VECTORS: SPEC-69, Falcon table coverage (system A)

- New file `vectors/falcon_coverage.json`: 16 valid signatures (`yugen-falcon`) chosen so that
  `h` and `c` take 0, 1, 2, 6143 to 6146, 12287, 12288; the draws take 0, 12289, 24578, 36867,
  49156, 61444, 61445, 65535; `s1`, `s2` take −1, 0, 1; some `k` is 0; with `c`, `s1`, `k` and
  the norm recorded, and a summary of the coverage reached (6,026 distinct `h`, 5,959 distinct
  `c`, `s2` in [−555, 935], `s1` in [−636, 832], norm up to 32,374,390). `|s2|` near 2047 and
  `|s1|` near 6144 are not reachable by valid signatures.
- §11.4: a circuit with lookup tables MUST test every table entry exhaustively against an
  independent second definition.
- **Circuit author: add the exhaustive table test and run the coverage set; no circuit change.**

### TEXT: SPEC-70, how the signature is bound to the transfer (finding S-1)

- §11.1.2: the node recomputes the transfer hash from the on-chain bytes, derives `m` with the
  context `YugenTransferV1` and supplies it as P7; no constraint sees the transfer hash; P7 is
  never taken from a prover. `statement-theorem.md` Corollary A0′ cites it.
- **Circuit author: no change.**

### Reference implementation and checkers

- `statement::precheck`; `check_statement` evaluates the `rpos` bound in mode 1 only.
- `check_statement.py` also checks `prechecks.json` and recomputes `falcon_coverage.json`
  (F2 to F5, `c`, `s1`, `k`, norm, draws, hits, summary) from the text.
- Platforms: vectors regenerated byte-identical (20 files) and the whole test suite passing on
  `aarch64-apple-darwin`, `x86_64-apple-darwin` (Rosetta 2) and `wasm32-wasip1` (Node WASI),
  2026-11-19.

## 0.2.1

**Changes the statement (C2, C11). Depth only: no hash, encoding or constraint form changes.**

### STATEMENT: SPEC-63, exit-registry depth 40

What a circuit author changes, relative to 0.2:

- **C11.1, C11.2:** `RegRoot` runs over **40** levels instead of 32. The loop bound changes,
  the level byte `l` takes the values 1 to 40, and the root is `cur_40`. The `reg-node` call is
  unchanged (`SHA3-256(left || right || 59 67 00 74 || l)`, 69 bytes, lane layout as in 0.2),
  and so are `reg-leaf`, `reg-empty` and the range check `lo < t < hi`.
- **Witness:** `rpath_i` has **40** siblings (was 32), level 1 first; in `statement.json`,
  `reg_path` is 1,280 bytes (was 1,024).
- **C2:** `0 ≤ rpos_1, rpos_2 < 2^40` (was `2^32`). If `rpos` is decomposed into bits that
  select left or right, it is now 40 bits.
- **Cost:** 8 more `reg-node` permutations per real spend, in mode 1 only. Mode 0 is unchanged.
- **Values that move:** `RE_1` to `RE_40` (`registry.json`), P9 (`reg_root`) of every
  statement vector (mode 0 included, because P9 is always supplied: the empty or small
  registry has a different root at depth 40), and the registry paths of mode-1 vectors. P1 to
  P8, the note-tree values and the transfer hash are unchanged from 0.2.
- **Vector renamed:** `recovery-reg-pos-2^32-1`/`-2` are now `recovery-reg-pos-2^40-1`/`-2`
  (still expecting `C2`).

### NODE: SPEC-63, permanent exit tags

- A tag enters the registry with its first mined commit and never leaves; expiry removes the
  pending commit only. An expired holder commits again and exits; its tag only blocks mode-1
  spends of its own address.
- Every commit burns `EXIT_COMMIT_FEE` (new, provisional: 100,000 zatoshi) and pays it to no
  output. A commit beyond `2^40 − 1` tags is invalid. §13.1.4 has the sizing arithmetic.
- `exit_rules.json` gains `expired-commit-keeps-tag-recommit-and-exit`, with new step kinds
  `expire` and `registry`.

### WALLET

- SPEC-60's broadcast rules stay, as defence in depth.

### Reference implementation

- Bug found by the wasm32 run and fixed: `Registry::non_member` shifted a `usize` position by up
  to 39 bits, which overflows on 32-bit targets once the depth is 40 and gave wrong sibling
  paths there; it now shifts a `u64`. Vectors were unaffected (generated on 64-bit targets).
- Platforms: vectors regenerated byte-identical (18 files) and the whole test suite passing on
  `aarch64-apple-darwin`, `x86_64-apple-darwin` (Rosetta 2) and `wasm32-wasip1` (Node WASI),
  2026-11-19.

### Text

- §3.3 says that the two tree-node calls are the only SHA3-256 calls Yugen makes, and why.
- `spec_version` is `"0.2.1"`.

## 0.2

Base for the circuits: the two circuit agents implementing C0 to C11 started from commit
`ea10730` (version 0.1). Of the changes below, **only SPEC-61 affects the statement.**

### STATEMENT: SPEC-61, tree-node framing

- **Constraints touched:** C5.1 and C5.2 (`Root`, §6) and C11.1 and C11.2 (`RegRoot`, §13.1.4).
  No constraint is added or removed; the witness layout, the public inputs P1 to P9, the
  evaluation order (§11.6) and the failure labels are unchanged.
- **Encoding changed, note tree (`0x21`):**
  - was `SHAKE256(59 67 00 21 || l || c0 || c1 || c2 || c3)[0..32]` (133 bytes);
  - is `SHA3-256(c0 || c1 || c2 || c3 || 59 67 00 21 || l)` (133 bytes, output 32 bytes).
- **Encoding changed, exit registry (`0x74`):**
  - was `SHAKE256(59 67 00 74 || l || left || right)[0..32]` (69 bytes);
  - is `SHA3-256(left || right || 59 67 00 74 || l)` (69 bytes).
- **What a gadget changes:** the children are absorbed at byte 0, so they fill lanes 0 to 15
  (note tree) or 0 to 7 (registry) of the Keccak state exactly. The suffix, the level and the
  padding are constant per `id` and level:
  - note tree, lane 16 (bytes 128 to 135): `59 67 00 21 l 06 00 80`;
  - registry, lane 8 (bytes 64 to 71): `59 67 00 74 l 06 00 00`, lanes 9 to 15 zero, lane 16
    `00 00 00 00 00 00 00 80`.

  The padding byte after the input is `0x06` (SHA3) where SHAKE256 has `0x1f`. One Keccak-f
  permutation per node, as before; capacity and rate are the same as SHAKE256's.
- **Unchanged:** `leaf` (`0x20`), `reg-leaf` (`0x73`), the empty-leaf constants
  `E_0 = H_yugen-empty()` and `RE_0 = H_reg-empty()` (framed SHAKE256), and every other hash of
  the statement (`nkc`, `rk`, `sig`, `auth`, `cm`, `nf`, `rho`, `nf-dummy`, `exit-tag`), and
  Falcon F2.
- **Values that move:** `E_1` to `E_20`, `RE_1` to `RE_32`, every note-tree and registry root,
  so P1 and P9 of every statement vector. The anchor root is an input of the transfer hash, so
  `transfer_hash`, P7 (`m`) and the Falcon signatures in `statement.json` and `transfer.json`
  move too. Re-take every vector file; none of the existing statement vector names changed.
- **New negative vectors** (`statement.json`): `note-path-under-v0-node-framing` (expects
  `C5.1`) and `registry-path-under-v0-node-framing` (expects `C11.1`): a membership proof built
  with the version-0.1 framing.
- **New vector kind** (`hash.json`): `"mode": "node"` with `level` and `children`, for `0x21`
  and `0x74` at levels 1, 20 and 32.
- §3.3 states the separation argument for every Keccak call in Yugen; §3.2 gains a "tree node"
  mode. (Registry depth was 32 in 0.2; see 0.2.1.)

### NODE: hash-only exit (SPEC-55 to SPEC-59)

None of these changes the statement: C11 computes the exit tag as before, and the message
encodings (commit 65 bytes, refresh 33 bytes, reveal) are unchanged.

- SPEC-55: pending commits keyed by `(xc, t)`; X2 needs both; a same-`xc` commit under another
  tag is inert. The reference's `ExitError::TagMismatch` is gone (it is `NoCommit`).
- SPEC-56: X8 releases a held claim when no pending commit **with the same tag** is earlier.
- SPEC-57: refresh valid only when `expiry − EXIT_REFRESH_LEAD ≤ g ≤ expiry`; new provisional
  parameter `EXIT_REFRESH_LEAD = 1,152`.
- SPEC-58: `EXIT_REVEAL_MIN = 112` in both eras (was 100); `EXIT_REVEAL_MIN_RECOVERY` removed.
- SPEC-59: X4 has no frozen-mode cut-off; frozen-mode claim buckets come from the note's tree
  position; an exit claim released in frozen mode is settled under §13.3.9, not paid.
- New vector file `exit_rules.json`: commit, refresh, reveal and release sequences with the
  outcome of each step, replayed independently by `check_vectors.py`.

### WALLET

- SPEC-60: reveal broadcast rules (broadcast only when valid in the next block; keep a commit
  under the tag pending until a reveal is accepted below the reorganisation depth).
- SPEC-62: payment requests: issue day from the issuer's anchor; a re-built transfer with the
  same `nf_1` keeps every request amount at its `j`; credit window without upper bound, the same
  live and on restore. `request.json` gains the fields `issue` and `conflicting_payment`;
  existing fields are unchanged. `spec/request-lemmas.md` is the analysis.

### Vectors and documents

- `spec_version` in every vector file is the string `"0.2"` (was the number `0`).
- New: `vectors/exit_rules.json`, `spec/request-lemmas.md`, this file.

## 0.1 (commit `ea10730`)

The document still said "version 0"; this label is given here so the two can be told apart.
Decisions SPEC-38 to SPEC-54, and `statement-theorem.md`.

- **STATEMENT**, SPEC-38: new constraint **C0**, `nf_1 ≠ nf_2`, on public input P2; the verifier
  MUST check it before the proof, a circuit MAY enforce it. New negative vectors
  `same-note-spent-twice` and `same-note-spent-twice-recovery` (expect `C0`), which satisfy C1
  to C11.
- **STATEMENT (labels only)**, SPEC-54: the mode-1 evaluation order of the reference is C10.1,
  C11.1, C10.2, C11.2; this fixes which label a multi-violation vector records. Constraints
  unchanged.
- **NODE**, SPEC-38 and SPEC-52: the decoder rejects equal nullifiers and `value_balance`
  outside `[−MAX_MONEY, MAX_MONEY]` (compared as signed integers), before P5 and P6 are formed.
  New decode rejections in `transfer.json`.
- **NODE**, SPEC-39 to SPEC-50: reveal minimum 100 (now 112, SPEC-58), commit order, the
  canary-root bounty outside the pool, and the consensus safety rules of §13.3 with
  `safety.json`.
- **WALLET**, SPEC-53: signer counter rule.
- Text only, SPEC-51: the framing claim against Falcon's hash-to-point corrected; vector kind
  `framing-coincidence` in `falcon.json`.

## 0 (commit `d2595fd`)

First version: decisions SPEC-1 to SPEC-37, the registry, keys, notes, the tree, transfers,
anchors, requests, packages, the wallet statement C1 to C11 with Falcon F1 to F5, addresses,
the hash-only exit and the canary; vectors for every section.
