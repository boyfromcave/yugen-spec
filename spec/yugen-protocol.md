# Yugen protocol specification, version 0.5.5

Yugen is the post-quantum shielded pool network upgrade for Ycash. This document is normative
for the wallet, the node and the two proof circuits. It fixes every byte the design plan
left open, and adopts the results of step 0.2 (`yugen-falcon`, scheme version 1), the accepted
findings of the step 0.9 review (R-numbers) and of the step 0.7 models, and, since version 0.3
(plan step 0.14), the bundle: its transaction format, its statement, its node rules, fees and
block weight (§15, §16). Sections keep their numbers from version to version; the bundle
sections are appended after §14 for that reason (SPEC-71). Version 0.3.1 adopts the eleven
findings of the step 0.13 models against version 0.3 (B-1 to B-4, O-1, O-2, K-1, X-4, W-1, W-2,
I-1) as node rules, with the lead architect's incentive rule for I-1 (SPEC-96 to SPEC-108); no
circuit changes. Version 0.3.2 adds a proof-count cell to the bundle statement with the bound
`MAX_TREE_PROOFS` for which both proof systems' parameter rows are certified (SPEC-109; bundle
circuits change, leaf circuits do not), and records each proof system's own binding of a leaf's
public inputs in Appendix A, with its place in the separation argument of §3.3 (SPEC-110).
Version 0.3.3 pins the byte order of the exit-registry comparison in C11 (big-endian, as both
proof systems built it) and adds mode-1 vectors over a registry with entries that hold both
systems to it (SPEC-112), adopts the two proof teams' findings on the mode-1 text (SPEC-113 to
SPEC-119), brings Appendix A up to the systems as built, with identifiers per kind, mode and
leaf row, and records the lead agent's decisions of 2026-11-19 on transcripts, salts, zero
knowledge and query schedules, those not yet built as binding from the release that builds them
(SPEC-120 to SPEC-125). No constraint, public input or encoding changes.
Version 0.3.4 applies the three defects the step 0.13 models found in the pool's safety rules,
each as the models checked it clean (K-2, O-3, I-2: SPEC-127 to SPEC-129), records the
incentive region of finding I-3 as normative parameter constraints with the safety parameters
provisional until calibration (SPEC-130), and closes a masking that the K-2 fix opens (SPEC-131).
It also derives rule W4's leaf limits from the certified leaf rows, per system, since the
0.3.3 constant was below every real leaf transfer (SPEC-132). Node rules only; no circuit
statement changes.
Version 0.4 is the **security profile release** (SPEC-133 to SPEC-145): it adopts security
profile Y of `yugen-proofs` `docs/decision-security-profile.md` (revision 2) with the corrections
of its referee report, and states the level of each security goal in §18. It changes encodings,
digests and public-input lengths: the binding set (`cm`, `nkc`, the note tree, the exit
registry, `rho` and the transfer hash) moves to 48-byte SHAKE256 outputs (SPEC-133); the
note-tree hash becomes a named parameter with two fully specified FIPS shapes, T1 and T1b, the
choice between them open (SPEC-134); the transfer hash covers the hash of the anchor block and no
anchor below activation is valid, so no non-canary statement is predictable (SPEC-135); a wallet
credits a commitment once (SPEC-136); packages, addresses and transport move to ML-KEM-1024
(SPEC-137); seeds carry 256 bits of entropy (SPEC-138); Falcon-1024 is specified as scheme `0x02`
and refused until a release enables it (SPEC-139); the leaf limits, the salts and the private
retrieval PRG follow the profile (SPEC-140 to SPEC-142). **Every vector file but one changes.**
Before release, 0.4 takes the fixes of its independent review and of the step 0.13 models'
findings against 0.3.4 (SPEC-146 to SPEC-155): every 48-byte value compared and bound on all 48
bytes, with vectors that alter bytes 32 and 47 (SPEC-146); the reason for keeping the statement
layer at 32 bytes restated (one side of a collision can be precomputed), the activation height on
the anchor grid and the tree's position selectors constrained (SPEC-147); fee income bounded by a
per-window fee budget (SPEC-148, model O-4); the incentive-region and SPEC-131 texts corrected
(SPEC-149, I-5, V-1); one consensus mode per signature scheme (SPEC-150); every hash call listed
and the hybrid transport key specified (SPEC-151); system B's Merkle hash as decided (SPEC-152);
the source of every salt (SPEC-153); reorganisations and the exact block hash (SPEC-154); and the
security section's citations verified, with `dep_sighash`'s level and selfish mining stated
(SPEC-155).
Version 0.4.1 is a **safety-rules release** that applies the step 0.7 models' findings against
0.4 (`yugen-models` `docs/findings.md`, "Findings against yugen-spec version 0.4"; SPEC-156 to
SPEC-162): the fee budget is per block, `floor(Kf / OUTFLOW_WINDOW)`, and the window's fee counter
is gone, so no miner can spend another's budget (SPEC-156, O-5); a canary pause leaves the
cool-down as it was (SPEC-157, P-2); `OUTFLOW_FEE_PERMILLE` is provisionally 250, with a normative
calibration constraint (SPEC-158); a wallet judges its transfer dropped from the anchor block hash
on the chain, not from a mempool (SPEC-159, A-2); the forging miner's window under reorganisation
is stated as a bound, 194 honest blocks against 95 (SPEC-160, A-1); the rate at which a forger who
broke both systems drains the pool is `K + Kf` a window, not `K` (SPEC-161, O-6); and a release
that clears a system's canary record changes that system's transport or `BRANCH_ID`, so the pause
switch is bounded per release (SPEC-162). Node, wallet and text changes only: **no circuit
statement changes** (C0 to C11, P1 to P9, every hash input and encoding, the bundle statement).
Version 0.4.2 applies the step 0.7 models' re-check of 0.4.1 and two rulings of the lead architect
(SPEC-163 to SPEC-169): the release rule is enforced, not assumed: a canary record is cleared only
at the activation height of a network upgrade, every upgrade has a new `BRANCH_ID`, which a
claim's transfer hash covers, so no claim held from before an upgrade is valid after it, and the
clear re-arms the canary and its reserve (SPEC-163, SPEC-164, R-1); a wallet resubmits a valid
transfer it waits on when no mempool holds it, and re-makes a payment only when every transfer made
for it is dropped (SPEC-165, A-3); the fee constraint states the design load as the fee income of
the fullest block (SPEC-166); a block's fee income above `kf` is paid up to `af` more, inside the
gross cap `G` (`OUTFLOW_FEE_EXCESS_PERMILLE` 500, the lead architect's ruling on the models' option
(v): three times 0.4.1's pay at full blocks, the forger's rate unchanged; SPEC-167); Appendix A's
query counts follow the "every t" counting convention (SPEC-168); and the vectors the models asked
for (SPEC-169). Node, wallet, text and proof-parameter changes: **no circuit statement changes**
(C0 to C11, P1 to P9, every hash input and encoding, the bundle statement); the proof systems'
consensus rows take more queries (Appendix A), which changes proofs, not statements.
Version 0.4.3 applies the step 0.7 models' re-check of 0.4.2 (findings M-1, M-2, R-2, A-4, V-4;
SPEC-170 to SPEC-174) and the lead architect's ruling on how proof soundness is claimed (plan
decision SQ-54, "Keep 256-bit, state both"; SPEC-175): the maturity-doubling trigger reads the
gross outflow of the `OUTFLOW_WINDOW` blocks before the output's block **less the fee excess**
(SPEC-170, M-1), with its window, its pool balance and a queued output's creation pinned down
(SPEC-171, M-2); the canary reserve's conservation counts later upgrades' funding (SPEC-172, R-2);
a wallet re-makes a transfer, not a payment, when every version of it is dropped (SPEC-173, A-4);
the anchor-height floor's vectors show the floor alone (SPEC-174, V-4); the worst-case honest exit
delay under the fee rule is stated (§13.3.5); and category 1 soundness is stated as claimed on
attack cost, with the proven bounds and their conditions beside it (§18.1, Appendix A). Node,
wallet and text changes only: **no circuit statement changes**.
Each choice made here is recorded
with its reason in [`decisions.md`](decisions.md) as SPEC-n; what changed between versions, in
the terms a circuit author needs, is in [`CHANGELOG.md`](CHANGELOG.md).

Version 0.4.5 adopts option (v), the **slim slice**, of `yugen-proofs`
`docs/design-private-tag-filtering.md` (`d53ea58`) with every condition of its referee report
`docs/slim-slice-referee.md` (`f7ca82e`), as recorded in `yugen-proofs` `docs/decision-request-tag-retrieval.md` (`1258ac6`) (SPEC-184 to SPEC-187): the
request tag is keyed by a public digest `n_j` of `nf_1 || j` (§7.6), every wallet downloads 14
bytes per applied output instead of 60 (§17.1), and matched slots are fetched by private retrieval
under a fixed count per sync (§17.8). It also applies the models team's sync-privacy findings P-1
to P-5 at 0.4.4 (`yugen-models` `docs/findings.md`, `ac8e5c4`; SPEC-188 to SPEC-191): queries first in
a session, posts in their own sessions over an anonymising transport, a fixed count of bucket lists,
the backlog's wait stated. Wallet and host rules only; no circuit statement changes.

Version 0.4.6 applies the models team's re-check at 0.4.5 (`yugen-models` `docs/findings.md`,
`9f14368`, findings S-1 to S-3; SPEC-192 to SPEC-195): every retrieval answer, real or cover, is
checked and any failure gives one reaction at one time (§17.1, §17.8 item 3); matches dropped after
a flood are recovered by a full restore only; the wait a flood imposes on other requests is stated;
the backlog warning is `expiry < wait`. Wallet rules only; no circuit statement changes.

Version 0.4.7 applies the models team's re-check at 0.4.6 (`yugen-models` `docs/findings.md`,
`c43e6e4`, findings S-5, S-6; SPEC-196 to SPEC-198): the address records are served under a root
both hosts publish each sync, and every address answer, real or cover, carries its path and is
checked against that root, so SPEC-192's general rule holds with no exception (§17.5, §17.8 item 3);
the flooded request's slots a sync are stated per round; identifier `0xbf` is reserved for System
B's internal-node commitment. Wallet and host rules only; no circuit statement changes.

Version 0.4.8 applies the models team's re-check at 0.4.7 (`yugen-models` `docs/findings.md`,
`e61804a`, findings S-7, S-8; SPEC-199, SPEC-200): a catch-up sync receives the address count `n`
at every missed boundary from both hosts and rebuilds the per-boundary locator chain (§17.5, §17.8
item 2); cover address indices are drawn from `[0, n_h)`, and while `n_h = 0` no address query is
sent at all (§17.8 item 3). Wallet and host rules only; no circuit statement changes.

Version 0.4.9 adopts the bundle tree shape 4/4/5 (SPEC-201, the lead architect's decision of
2026-11-20): sub-bundles of at most 4 transfers, merges of at most 4 children, at most five merge
levels, so a bundle holds at most 4,096 transfers and 5,461 proofs (§2, §15.2). The bundle circuits'
fan-out and depth bounds change (BC-1, BC-3); the statement's encoding, hashes and cells do not.
`BUNDLE_TRANSFERS_MAX` and `MAX_TREE_PROOFS` are kept and are now unreachable.
Version 0.5.0 is **bundle mining** (SPEC-202 to SPEC-206, the lead architect's decision of 2026-11-20,
the bundle-mining design and decision record (not published)): miners prove every node of a bundle tree,
and every sub-bundle and every merge of two or more children carries its prover's payout record, bound
in the node's digest and paid by consensus from the bundle's fees in proportion to measured proving work
and the fee class beneath (§13.3.3, §15.2 to §15.4). Payout scripts are restricted to three exact
templates; the record outputs are the last outputs of the coinbase (§13.3.12); W5 counts the coinbase
bytes a bundle adds (§16.2). The merge digest's `attr` cell carries the merge's record (32 zero bytes
when unclaimed, so an unclaimed tree's digests are 0.4.9's); the merge circuits change, the leaf and
sub-bundle circuits do not. It also closes task F-2: `TREE_HASH` is T1 (SPEC-206). Node templates and
the proven-subtree relay are not consensus (Appendix B).
Version 0.5.1 is **pay per proof** (SPEC-207 to SPEC-212, the lead architect's decision of 2026-11-23):
the unit of work and pay is one proof of a published node. System A proves a node with one proof;
System B with two or three (one or two Internal proofs and a Top proof), which different miners prove.
A record node therefore carries a **record list**, one payout record per proof (`A`, `I1`, `I2`, `T`;
§15.2), bound into the node's digest through one cell, `attr = H_node-recs` over four record cells
(§15.3, identifier `0x8a`); pay is computed per record from per-proof work weights (§13.3.3); the
`share` field is dropped; each distinct payout script is listed once in the bundle's **payee table**
and a record is a 2-byte index into it (SPEC-213; the record cells hash the script bytes, never the
index); the record run is capped at `RECORD_RUN_MAX` entries (§13.3.12). System A's
programs do not change (`attr` stays an opaque cell); System B's Internal statements carry their
prover's record cell and its Top circuits open `attr` (BC-6). No level multiplier and no pay for
speculative losers in consensus (SPEC-210). Every bundle statement digest moves, the recursion canary
statement among them.
Version 0.5.5 (lead architect, 2026-11-26; SPEC-215, SPEC-216) keeps a bundle's VB records away from
the coins and outputs that rules reading only a transaction's own `vin` and `vout` judge: a deposit
of a coin a rule module tracks, of a coin created in the same block or of a coinbase coin is skipped
(S2), the skip is recorded in the undo data's applied mask, and a record output that is a vault
primitive act or a vault or intent template makes the bundle invalid (§15.6). Node rules only; no
circuit, encoding or vector changes.

- The reference implementation is the crate [`yugen-ref`](../yugen-ref); `check_statement`
  evaluates §11 directly, with no proof.
- The test vectors are in [`vectors/`](../vectors); §14 maps files to sections.
- Out of scope for this specification, and defined by later steps: the proof systems, their
  proof encodings and their verification keys (steps 0.4, 0.5, 1.1), except what Appendix A
  fixes about how each binds a leaf's public inputs and its verifying key, the enclosing transaction
  format and the extension of the ZIP-243 signature hash (step 1.2), the coinbase format and
  the verify-unit limit (step 1.4), mempool and relay policy (steps 1.6, 2.4), the mailbox
  protocol and PIR (steps 0.8, 3.1), the YED asset (phase P3).
- Plan step numbers are those of the plan's delivery section: phases P0, P1a, P1b, P3 and P4.
  There is no phase P2: bundling ships in P1a, and its steps keep the numbers 2.1 to 2.6
  (SPEC-89).

The words MUST, MUST NOT and MAY are used as in RFC 2119.

## 1. Conventions

- A byte string is written left to right; `a || b` is concatenation; `trunc_n(x)` is the first
  `n` bytes of `x`.
- `LE16`, `LE32`, `LE64` are unsigned little-endian encodings of 2, 4 and 8 bytes. `LE64s` is
  the two's-complement little-endian encoding of a signed 64-bit integer. Every integer in
  this protocol is little-endian, with two exceptions that come from other standards: Falcon's
  14-bit key packing and 16-bit hash-to-point draws (§11.4), and the comparison of exit tags
  as 256-bit big-endian integers (§13.1.4).
- Spends and outputs are numbered 1 and 2. Where an index `j` is hashed it is one byte with
  value 1 or 2.
- Heights are block heights. `h` is the height of the block that contains a transfer.
- XOR of byte strings is bytewise.
- "Wallet rule" marks a requirement on wallets that consensus cannot check; "node rule" marks
  a consensus check.

## 2. Parameters

A parameter marked provisional has the value used by the reference implementation and the
vectors; the named step or decision fixes it. Changing one changes vectors, never the layout.

| Name | Value | Meaning | Status |
|---|---|---|---|
| `BRANCH_ID` | `0x59474e30` | Yugen consensus branch ID | provisional, step 1.2 |
| network byte | `0x00` main, `0x01` test, `0x02` regtest | | fixed |
| `ASSET_YEC` | 0 | asset identifier of YEC | fixed |
| `ASSET_YED` | 1 | reserved for YED (phase P3) | fixed |
| `ACTIVATION_HEIGHT` | 4,096 in the reference and vectors | the height of the block that activates Yugen; no anchor height below it is valid (§8.1, SPEC-135). **MUST be a multiple of `ANCHOR_GRID`** (16), so that the activation block is itself the first valid anchor height (SPEC-147) | provisional, set by the release per network (step 1.2) |
| `TREE_HASH` | **T1** (4-ary, depth 20) | the note-tree hash: SHAKE256 with a 384-bit output in shape T1, §6; T1b (binary, depth 40) is the recorded alternative, its vectors kept as non-consensus | **fixed** since 0.5.0 (SPEC-206, task F-2 closed) |
| `TREE_DEPTH` | 20 | levels of the note tree (40 under the recorded alternative T1b) | fixed with `TREE_HASH` |
| `ANCHOR_GRID` | 16 | anchor heights are multiples of it | fixed |
| `ANCHOR_WINDOW` | 96 | blocks an anchor stays valid | fixed |
| `ANCHOR_MIN_DEPTH` | 3 | wallet rule for choosing the anchor (§8.3) | provisional, step 1.8 |
| `BASE_FEE` | 100,000 zatoshi | base fee `f` | provisional, SQ-3 |
| `MAX_MONEY` | 2,100,000,000,000,000 zatoshi | Ycash's money supply limit | fixed |
| `OTAG_EPOCH_BLOCKS` | 8,064 | outgoing-tag epoch | provisional, step 1.8 |
| `OTAG_GAP` | 20 | restore gap limit for outgoing tags | provisional, step 1.8 |
| `DAY_BLOCKS` | 1,152 | blocks per request day | provisional, step 1.8 |
| `REQ_LIFETIME_DAYS` | 7 | request lifetime | fixed (R-21) |
| `REQ_SCAN_PER_DAY` | 256 | restore scan bound per day without a high-water mark | provisional, step 1.8 |
| `REQ_GAP` | 20 | restore gap limit past the last request found in a day | provisional, step 1.8 |
| `MEMO_LEN` | 512 | memo length when present | fixed |
| `HTP_SAMPLES` | 680 | hash-to-point draws `K` | fixed (step 0.2) |
| `FALCON_BOUND` | 34,034,726 | `floor(beta^2)` of Falcon-512 | fixed |
| `HTP_SAMPLES_1024`, `FALCON1024_BOUND` | 1,292; 70,265,242 | the same for Falcon-1024, scheme `0x02` (§19) | fixed; scheme `0x02` not enabled |
| `SEED_ENTROPY_MIN_BITS` | 256 | least entropy of a wallet seed (§4.1, SPEC-138) | fixed |
| `REORG_DEPTH_MAX` | 99 | deepest reorganisation a node accepts (Ycash `MAX_REORG_LENGTH`) | fixed |
| `EXIT_REVEAL_MIN` | 112 | earliest reveal after the commit height, in both eras; MUST exceed `REORG_DEPTH_MAX` and be at least `ANCHOR_WINDOW + 16` | fixed (SPEC-39, SPEC-58) |
| `EXIT_REVEAL_MAX` | 40,320 | latest reveal after the commit height | fixed (R-20) |
| `EXIT_REFRESH_LEAD` | 1,152 | a refresh is valid only this many blocks or fewer before the commit's expiry | provisional, step 1.7 (SPEC-57) |
| `EXIT_PAYOUT_MAX` | 520 | longest payout script | provisional, step 1.7 |
| `REG_DEPTH` | 40 | levels of the exit-registry tree | fixed (SPEC-63) |
| `EXIT_COMMIT_FEE` | 100,000 zatoshi | burned by every exit commit | provisional, step 1.7 (SPEC-63) |
| `CANARY_VALUE` | 1,000 YEC | value of the funded canary note | provisional, SQ-21 |
| `CANARY_CLAIM_MIN` (`V_c`) | 1 YEC | least public withdrawal of a canary claim (root, system or recursion) | provisional, SQ-21 |
| `BASE_FEE` × `2^fee_class` + `LEAF_PROOF_FEE` | §16.1 | the fee of a transfer | — |
| `WEIGHT_RATE` | 100 zatoshi per 1,000 weight bytes | the node lines' minimum relay rate, as a consensus constant | provisional, SQ-3 |
| `LEAF_PROOF_MAX_A`, `LEAF_PROOF_MAX_B` | 719,116 and 817,736 bytes | the longest leaf proof of each system at its certified consensus leaf rows (Appendix A), every mode and admitted shape; the most a leaf transfer's proof of that system may be (§16.2, W4) | provisional: profile Y's leaves, the larger known figure for each system (SPEC-140); since 0.5.2 restated at the revision-9 rows from measurement and the calculator's worst case (SPEC-214) |
| `LEAF_BYTES_RESERVE` | 18,480 bytes | a leaf transfer transaction's bytes without its proofs at their largest (two long packages, envelope, transparent parts); block bytes kept free of bundles (§16.2) | provisional, restated with the package sizes |
| `LEAF_RESERVE` | `ceil((LEAF_PROOF_MAX_A + LEAF_PROOF_MAX_B + LEAF_BYTES_RESERVE) / 1000) × 1000` = 1,556,000 bytes | block weight kept free of bundles; the most a leaf transfer may weigh (§16.2); derived, never set on its own (SPEC-132) | follows the three above |
| `LEAF_PROOF_FEE` | `WEIGHT_RATE × LEAF_RESERVE / 1000` = 155,600 zatoshi | surcharge of a transfer with flag `LEAFFEE` (§16.1) | follows `LEAF_RESERVE` |
| `BLOCK_BYTES_MAX` | 2,000,000 | block bytes, proofs excluded | fixed |
| `BLOCK_WEIGHT_MAX` (`W`) | 4,000,000 | block bytes plus proof bytes | fixed at launch |
| `PROOF_BYTES_MAX` | 1,835,008 (1.75 MiB) | longest proof | fixed |
| `BUNDLE_LEAVES_MAX` | 4 | transfers of one sub-bundle | fixed (SQ-40 as amended; SPEC-201) |
| `BUNDLE_ARITY_MAX` | 4 | children of one merge | fixed (SQ-40; SPEC-201) |
| `BUNDLE_DEPTH_MAX` | 5 | merge levels above a sub-bundle | fixed (SQ-40 as amended; SPEC-201) |
| `BUNDLE_TRANSFERS_MAX` | 16,384 | transfers of one bundle tree; a limit of its own, kept since 0.4.9 and unreachable (the three above admit at most 4,096; §15.2) | fixed (SPEC-201) |
| `MAX_TREE_PROOFS` | 20,000 | proofs of one bundle tree, counted by the proof-count cell of §15.3; the bound both proof systems' parameter rows are certified for; kept since 0.4.9 and unreachable (the shape admits at most 5,461; §15.2) | fixed (SPEC-109, SPEC-201) |
| `PKG_BUCKET_BITS` | 8 | width of the bucket written beside an on-chain package (§7.1, §17.4) | provisional, step 1.10 |
| `PKG_BUCKET_FLOOR` | 64 | addresses a package bucket should hold (R-26); wallet rule of §17.4 | provisional, step 1.10 |
| `PKG_PACKAGES_PER_ADDRESS` | 2 | on-chain packages per receiving address that the width estimate of §17.4 assumes | provisional, step 1.10 |
| `SYNC_PERIOD_BLOCKS` | 16 | blocks between a wallet's syncs (§17.8, SPEC-177) | provisional, step 1.10 |
| `SYNC_PATH_QUERIES` | 8 | path-record queries in every sync, real or cover (§17.8) | provisional, step 1.10 |
| `SYNC_ADDR_QUERIES` | 2 | address-record queries in every sync, real or cover (§17.8) | provisional, step 1.10 |
| `ADDR_TREE_DEPTH` | 24 | depth of the address-record tree, `2^24` records (§17.5, since 0.4.7) | provisional, step 1.10 |
| `ADDR_RECORD_MAX` | 2,468 | longest record of §12.3: `del_hash` 32, full address 1,651 + hosts field ≤ 769, tag 16 (§17.5, since 0.4.7) | fixed by §12.1 |
| `SYNC_SLOT_QUERIES` | 4 | incoming-slot queries in every sync, real or cover, over the slot window (§17.8, SPEC-184) | provisional, step 1.10 |
| `SLOT_FLOOD_BOUND` | `4 × SYNC_SLOT_QUERIES` = 16 | pending slot matches of one request above which the wallet shows the request as flooded (§17.8, SPEC-186) | provisional, step 1.10 |
| `SYNC_ADDR_SLOTS` | 4 | bucket-list keys fetched per epoch, own receiving addresses first, cover keys for the rest (§17.8 item 2, SPEC-190) | provisional, step 1.10 |
| `SLOT_WINDOW_SLICES` | 9 | incoming slices in the slot-query window of one sync (§17.8, SPEC-185) | fixed with `REQ_LIFETIME_DAYS` (7 + 2) |
| payout templates | P2SH 23, P2PKH 25, `TX_PQPKH` 35 bytes | the only record scripts (§15.2, SPEC-203); `HOST_SCRIPT_MAX` (64) retired in 0.5.0 | fixed |
| record slots | 3 for a node of 1 or 2 inputs (`A`, `I1`, `T`), 4 for 3 or 4 (`A`, `I1`, `I2`, `T`) | since 0.5.1 (SPEC-207): the records of a record node, one per proof (§15.2) | fixed |
| `RECORD_RUN_MAX` | 5,460 | since 0.5.1 (SPEC-211): the most entries of a block's record run (§13.3.12), the records of one full tree; also the most entries of a bundle's payee table (§15.2, SPEC-213) | fixed |
| system byte | `0x01` system A, `0x02` system B | names a proof system where one is hashed | fixed |
| scheme byte | `0x01` Falcon-512 (launch), `0x02` Falcon-1024 (specified, not enabled) | the signature scheme of an address (§5.1, §19) | fixed; `0x02` enabled only by a release |
| `PROOF_SALT_BYTES`, `LEAF_SALT_BYTES_A`, `LEAF_SALT_BYTES_B` | 80, 80, 96 | per-proof salt and Merkle-leaf salts of leaf proofs (A-9, A-10, SPEC-141) | row fields; binding from the release that builds them |
| `DPF_SEED_BYTES` | 32 | seed length of the private-retrieval DPF (§17.6, SPEC-142) | fixed |
| safety parameters | §13.3.1 | ratchet, outflow, maturity, pause, provers' pay, bounties, frozen mode | provisional, step 1.7 |
| `MAILBOX_EPOCH_BLOCKS` | 1,152 | mailbox bucket epoch | provisional, step 3.1 |
| `BUCKET_BITS` | 16 | bucket identifier length `b` | provisional, step 3.1 |
| address HRP | `yug`, `yugtest`, `yugregtest` | Bech32m prefix of short addresses | provisional, step 1.8 |
| request HRP | `yugreq`, `yugreqtest`, `yugreqregtest` | Bech32m prefix of payment requests | provisional, step 1.8 |

## 3. Hashing

### 3.1 The framing

Every hash and PRF call of Yugen is

```
out = SHAKE256( 0x59 || 0x67 || 0x00 || id || body )[0 .. n_id]
```

`0x59 0x67` is ASCII `Yg`, `0x00` is the framing version, `id` is one byte from the registry
in §3.2, and `n_id` is the output length the registry gives `id`: **48 bytes for the binding set,
32 bytes for every other identifier** (and 66 for the one PRG call `dpf-prg`, §17.6). The
binding set (SPEC-133) is every digest whose collision both proof systems would accept as a true
statement and that can be searched for offline, before the colliding value is used: `nkc`, `cm`,
`rho`, the note-tree calls (`leaf`, `node`, `node-b`, `yugen-empty` and the canary roots that
stand in for anchor roots), the exit-registry calls (`reg-leaf`, `reg-node`, `reg-empty`), and
the transfer hash (§18.2 gives the reason for each, and for each 32-byte identifier why it is not
in the set). A digest of the binding set is never read at 32 bytes: a 32-byte prefix of a 48-byte
output is not the call's output. **Every comparison of two 48-byte values covers all 48 bytes**
(node rules, the statement's constraints, §11.3, and every bundle circuit's copy of `pi`), and a
field that carries one is 48 bytes on the wire and in every hash input, so a 32-byte value can
never stand in one (SPEC-146).

*0.3 values and 0.4 values (SPEC-146).* For identifiers whose body grew in 0.4 (`cm`, `leaf`,
the tree and registry nodes, the transfer hash) a 0.3 call is refused by its body length. For
`nkc`, `rho` and `reg-leaf` (bodies of 32, 33 and 64 bytes, unchanged) and for the empty-body
identifiers (`yugen-empty`, `yugen-canary`, `canary-rho`, `canary-a`, `canary-b`, `canary-r`,
`reg-empty`) the body is unchanged, and **the 0.3 output is exactly the first 32 bytes of the 0.4
output** (SHAKE256 is an extendable-output function: one input, one stream, read to different
lengths). Only the output length separates them, and that is enough: no 0.3 value exists on any
chain (0.3 was never activated); every field that carries one of these values is 48 bytes
(§3.2, §7.1, §11.1, §15.3), so a 32-byte value in it is another value, compared on all 48 bytes;
and a collision of the 48-byte outputs needs all 48 bytes to agree, which knowing a 32-byte
prefix does not help with (the prefix of an output is public whenever the output is). The
identifiers are therefore **not** changed: a new identifier or a domain tag for these calls would
change no level and would cost a constant byte in every circuit for nothing. The vectors hold
both systems to the 48 bytes: every 48-byte public input (P1, P3, P9), every 48-byte witness value
a constraint hashes or compares (`rho_i`, `onkc_j`, the T1 and T1b path siblings, the registry
path siblings) and the transfer hash have negative vectors that alter byte 32 and byte 47
(`statement.json`, `statement_t1b.json`, `transfer.json` kind `transfer-hash-binds-48`, `bundle.json`
kind `leaf-binding`), and an evaluator that compares the first 32 bytes only accepts every one of
them (`tools/rule_mutations.py` M52 to M60).

Since 0.4 the tree-node calls are framed calls too (SPEC-134, which retires the SHA3-256
exception of SPEC-61). Their body is the level and zero padding before the children, laid out so
that every 48-byte child starts on a 16-byte boundary of its 136-byte Keccak block:

```
note tree, T1 (node 0x21):     body = l || 0^11 || c0 || c1 || 0^24 || c2 || c3        228 bytes, input 232 bytes, two blocks
note tree, T1b (node-b 0x2c):  body = l || 0^11 || left || right                       108 bytes, input 112 bytes, one block
exit registry (reg-node 0x74): body = l || 0^11 || left || right                       108 bytes, input 112 bytes, one block
```

In the T1 input the children sit at bytes 16, 64 (first block) and 136, 184 (offsets 0 and 48
of the second block); bytes 112 to 135 are zero. In a two-child input they sit at 16 and 64. The
level is one byte.

The registry gives each `id` exactly one of four modes, one output length, and for all but the
variable mode exactly one body length:

| Mode | Notation | Body |
|---|---|---|
| fixed | `H_name(m)` | `m`, of the registered length |
| keyed | `PRF_name(k, m)` | `k || m`, where `k` is 32 bytes and `k || m` has the registered length |
| variable | `Hvar_name(x)` | `LE64(len(x)) || x` |
| tree node | `Hnode_name(l, c_0 || … || c_{k-1})` | the level, zero padding and the 48-byte children in the layout above, of the registered length (228 or 108) |

An implementation MUST reject any call whose body length differs from the registry's, and MUST
read exactly `n_id` output bytes. The quoted labels are names for people; only `id` is hashed.
§3.3 shows that no two calls of Yugen can coincide.

**Why the tree nodes are laid out this way (SPEC-61, SPEC-134).** A tree node is hashed 20
(T1) or 40 (T1b) times per spend in every statement and 40 times per spend for the registry in
mode 1. System A's circuit measured about 1,060 VM cycles per level when the children straddle
its 16-byte cells against about 60 with them aligned (`yugen-proof-a`, as recorded for 0.3). 0.3
aligned 32-byte children by putting them first and switching the node to SHA3-256, which kept it
separated from the framed calls by the FIPS 202 padding domain. A 48-byte output is not a FIPS
202 output length of SHA3-256, so 0.4 keeps the frame first and pads after the level: the frame
and the level take 5 bytes, eleven zero bytes fill the first cell, and every child then starts on
a cell boundary; in T1 the first block ends with 24 zero bytes so that `c2` starts the second
block. The node is then an ordinary framed call, separated from every other framed call by its
`id` (§3.3), and the zero bytes are constants of the layout that a circuit fixes. Cost: T1 is two
Keccak-f a node (one in 0.3), T1b and `reg-node` one. The leaves are framed calls as before
(`leaf`, `yugen-empty`, `reg-leaf`, `reg-empty`). The layout without the padding (the children
straight after the level) is a different function: the statement vectors
`note-path-under-unpadded-node-framing` and `registry-path-under-unpadded-node-framing` hold a
circuit to the padded one.

The Falcon scheme of `yugen-falcon` makes two SHAKE256 calls outside this framing that begin
with a 16-byte ASCII label starting `Yu` (§4.4, §7.4); byte 1 differs from this framing's, so
they cannot collide with it. Falcon's hash-to-point (§11.4) absorbs `nonce || m`, 104 bytes with
no label, and the nonce is chosen by the signer, or by anyone producing a witness. No fixed or
keyed entry has a body of 100 bytes, and none may be given one. A variable-mode call on a
92-byte input does have a 100-byte body: a nonce `0x59 0x67 0x00 || id || LE64(92) || y`, with
`y` 28 bytes, makes the hash-to-point input equal the input of `Hvar_id(y || m)`, and the first
32 bytes of the hash-to-point stream then equal that call's output (`falcon.json`, kind
`framing-coincidence`). This gives nothing: the hash-to-point output is used only as the
challenge `c` of F2 to F5 and is never compared with, or substituted for, any framed hash, and
the framed call's input ends with the signed digest `m`, which the coincidence does not let
anyone choose. Rule for later revisions: no construction may compare a framed hash with a
Falcon hash-to-point output (SPEC-51).

### 3.2 Registry

Body lengths are in bytes and exclude the 4-byte prefix. For keyed entries the length includes
the 32-byte key, and the layout column shows the message after the key. For tree-node entries
the length counts the level, the padding and the children. "Out" is the output length `n_id`;
the 48-byte entries are the binding set (SPEC-133). Lengths that changed in 0.4 are marked †.

| id | Label | Mode | Body length | Out | Layout (message) |
|---|---|---|---|---|---|
| `0x01` | `master` | variable | — | 32 | wallet seed, 32 to 64 bytes |
| `0x02` | `acct` | keyed | 37 | 32 | `network(1) || LE32(account)` |
| `0x03` | `expand` | keyed | 33 | 32 | tag byte (§4.2) |
| `0x04` | `falcon-seed` | keyed | 37 | 32 | `network(1) || LE32(account)` (scheme `0x01`) |
| `0x05` | `nk-d` | keyed | 39 | 32 | `d(7)` |
| `0x06` | `kem-seed` | keyed | 40 | 32 | `d(7) || 0x00` or `d(7) || 0x01` |
| `0x07` | `rk-d` | keyed | 39 | 32 | `d(7)` |
| `0x08` | `salt-d` | keyed | 39 | 32 | `d(7)` |
| `0x09` | `del-token` | keyed | 39 | 32 | `d(7)` |
| `0x0a` | `falcon-seed-s` † new | keyed | 42 | 32 | `network(1) || LE32(account) || scheme(1) || LE32(group)`, scheme ≥ `0x02`, group 0 the account's key (§4.2, §19; SPEC-150) |
| `0x10` | `nkc` | fixed | 32 | 48 † | `nk_d(32)` |
| `0x11` | `rk` | fixed | 32 | 32 | `rk_d(32)` |
| `0x12` | `sig` | fixed | 930 | 32 | `0x01 || pk(897) || salt_d(32)`, scheme `0x01` |
| `0x13` | `auth` | fixed | 64 | 32 | `rkh_d(32) || sig_d(32)` |
| `0x14` | `cm` | fixed | 172 † | 48 † | `LE32(asset) || LE64(v) || auth_d(32) || nkc_d(48) || rho(48) || rcm(32)` |
| `0x15` | `nf` | keyed | 128 † | 32 | `rho(48) || cm(48)` |
| `0x16` | `rho` | fixed | 33 | 48 † | `nf_1(32) || j(1)` |
| `0x17` | `rcm-req` | keyed | 69 | 32 | `LE32(asset) || nf_1(32) || j(1)` |
| `0x18` | `rseed` | keyed | 137 | 32 | `nf_1(32) || j(1) || LE64(v) || rid(32) || memo_hash(32)` |
| `0x19` | `rcm` | fixed | 32 | 32 | `rseed(32)` |
| `0x1a` | `rid` | fixed | 80 † | 32 | `auth_d(32) || nkc_d(48)` |
| `0x1b` | `memo` | variable | — | 32 | memo, 0 or 512 bytes |
| `0x1c` | `dseed` | keyed | 40 | 32 | `LE32(anchor_height) || LE32(c)` |
| `0x1d` | `dummy` | keyed | 64 | 32 | `dseed(32)` |
| `0x1e` | `nf-dummy` | fixed | 32 | 32 | `dx(32)` |
| `0x1f` | `sig-1024` † new | fixed | 1826 | 32 | `0x02 || pk(1793) || salt_d(32)`, scheme `0x02` (§19) |
| `0x20` | `leaf` | fixed | 48 † | 48 † | `cm(48)` |
| `0x21` | `node` | tree node | 228 † | 48 † | T1: `level(1) || 0^11 || c0(48) || c1(48) || 0^24 || c2(48) || c3(48)` (§3.1) |
| `0x22` | `yugen-empty` | fixed | 0 | 48 † | empty |
| `0x23` | `yugen-canary` | fixed | 0 | 48 † | empty |
| `0x24` | `canary-nk` | fixed | 0 | 32 | empty |
| `0x25` | `canary-auth` | fixed | 0 | 32 | empty |
| `0x26` | `canary-rho` | fixed | 0 | 48 † | empty |
| `0x27` | `canary-rcm` | fixed | 0 | 32 | empty |
| `0x28` | `canary-a` | fixed | 0 | 48 † | empty |
| `0x29` | `canary-b` | fixed | 0 | 48 † | empty |
| `0x2a` | `canary-r` | fixed | 0 | 48 † | empty |
| `0x2b` | `canary-claim` | fixed | 38 | 32 | `LE32(BRANCH_ID) || network(1) || system(1) || tout_hash(32)` (§13.2.2) |
| `0x2c` | `node-b` † new | tree node | 108 | 48 | T1b: `level(1) || 0^11 || left(48) || right(48)` (§3.1); used only if `TREE_HASH` = T1b |
| `0x30` | `otag` | keyed | 40 | 32 | `LE32(epoch) || LE32(c)` |
| `0x31` | `pad` | keyed | 80 † | 32 | `cm_j(48)` |
| `0x32` | `req` | keyed | 39 | 32 | `d(7)` |
| `0x33` | `tag` | keyed | 44 | 32 | `LE32(asset) || n_j(8)` since 0.4.5 (SPEC-184); 69, `LE32(asset) || nf_1(32) || j(1)`, at 0.4.4 (SPEC-176); 36, `LE32(asset)` alone, before 0.4.4 |
| `0x34` | `val` | keyed | 69 | 32 | `LE32(asset) || nf_1(32) || j(1)` |
| `0x35` | `fill` | keyed | 65 | 32 | `nf_1(32) || j(1)` |
| `0x36` | `nonce` † new | fixed | 33 | 32 | `nf_1(32) || j(1)`; `n_j` is its first 8 bytes (§7.6, SPEC-184) |
| `0x40` | `transfer` | fixed | 424 † | 48 † | §7.3 |
| `0x41` | `tout` | variable | — | 32 | serialized transparent outputs |
| `0x42` | `pkg` | variable | — | 32 | note package |
| `0x50` | `kem` | keyed | 118 † | 32 | `ad(54) || plaintext_hash(32)` |
| `0x51` | `pkg-plain` | variable | — | 32 | package plaintext |
| `0x52` | `pkg-key` | fixed | 32 | 32 | `K(32)` |
| `0x60` | `ek` | fixed | 1568 † | 32 | `ek_d(1568)` |
| `0x61` | `hosts` | variable | — | 32 | hosts field of the full address |
| `0x62` | `addr` | fixed | 147 † | 32 | `version(1) || network(1) || flags(1) || ek_hash(32) || auth_d(32) || nkc_d(48) || hosts_hash(32)` |
| `0x63` | `loc` | fixed | 32 | 32 | `short(32)` |
| `0x64` | `key` | fixed | 32 | 32 | `short(32)` |
| `0x65` | `bkt` | fixed | 1572 † | 32 | `ek_d(1568) || LE32(epoch)` |
| `0x66` | `del` | fixed | 32 | 32 | `del_token_d(32)` |
| `0x70` | `exit` | fixed | 96 | 32 | `nf(32) || payout_hash(32) || rk_d(32)` |
| `0x71` | `payout` | variable | — | 32 | payout script |
| `0x72` | `exit-tag` | fixed | 80 † | 32 | `nkc_d(48) || rk_d(32)` |
| `0x73` | `reg-leaf` | fixed | 64 | 48 † | `lo(32) || hi(32)` |
| `0x74` | `reg-node` | tree node | 108 † | 48 † | `level(1) || 0^11 || left(48) || right(48)` (§3.1) |
| `0x75` | `reg-empty` | fixed | 0 | 48 † | empty |
| `0x80` | `leaf-pi` | fixed | 345 † | 32 | the public inputs P1 to P9 of a leaf (§15.3) |
| `0x81` | `bundle-list` | variable | — | 32 | the leaf digests of a sub-bundle, 32 bytes each |
| `0x82` | `host-script` | variable | — | 32 | a host script |
| `0x83` | `host-rec` | fixed | 34 | 32 | `host_script_hash(32) || LE16(0)`: the record cell of a claimed slot (§15.3; the two bytes were `LE16(share)` until 0.4.9 and are zero since 0.5.0) |
| `0x84` | `bundle-kids` | variable | — | 32 | the node digests of a merge's children, 32 bytes each |
| `0x85` | `bundle-node` | fixed | 72 | 32 | `depth(1) || auth_mode(1) || LE16(count) || content(32) || attr(32) || LE32(proofs)` (§15.3) |
| `0x86` | `proof` | variable | — | 32 | `system(1) || proof bytes` |
| `0x87` | `dep-prevouts` | variable | — | 32 | the outpoints of a deposit's inputs, 36 bytes each |
| `0x88` | `dep-script` | variable | — | 32 | the script code of a deposit input |
| `0x89` | `dep-sig` | fixed | 165 † | 32 | §15.5 |
| `0x8a` | `node-recs` new in 0.5.1 | fixed | 128 | 32 | `c_A(32) || c_I1(32) || c_I2(32) || c_T(32)`: the record cells of a node, its `attr` cell (§15.3, SPEC-208) |
| `0x90` | `idx` | fixed | 16 | 32 | `kind(1) || i(1) || LE32(slice) || tag(8, zero-padded) || LE16(page)` (§17.1) |
| `0x91` | `dpf-prg` † new | fixed | 32 | 66 | `seed(32)` (§17.6) |
| `0x92` | `dpf-out` † new | fixed | 32 | 32 | `seed(32)` (§17.6) |
| `0x93` | `transport-kem` † new | fixed | 1696 | 32 | `ss_M(32) || ss_X(32) || ct_M(1568) || ct_X(32) || pk_X(32)` (§17.7, SPEC-151) |
| `0x94` | `slim` † new | variable | — | 32 | a slim slice (§17.1), compared between the two hosts (SPEC-187) |
| `0x95` | `addr-leaf` † new | variable | — | 32 | `locator(32) || record` of one used index of the address-record tree (§17.5, SPEC-196) |
| `0x96` | `addr-node` † new | fixed | 65 | 32 | `level(1) || left(32) || right(32)` (§17.5) |
| `0x97` | `addr-locs` † new | variable | — | 32 | `locs_prev(32) || the locators appended since`, 32 bytes each (§17.5) |
| `0x98` | `addr-root` † new | fixed | 72 | 32 | `LE32(h) || LE32(n) || top(32) || locs(32)` (§17.5) |

**Reserved, System B private (SPEC-198).** `0xbf` is `H_int`, System B's internal-node
commitment: the framing of §3.1, `SHAKE256(Yg 00 bf || body)`, with a body that starts with a tag
byte `0x00` or `0x01` (`yugen-proofs` `docs/b-internal-node-referee.md`, condition 1). It is
evaluated only inside System B's proving and verifying, so it is in the framed class of §3.3 but has
no row above: no node, wallet or host computes it, and it is **not consensus-visible** (no node
rule, statement constraint, public input or vector reads its output). The reservation keeps every
other call separated from it by the `id` byte: no entry of this table may ever be given `0xbf`.

Identifiers not in this table are reserved. The tree-node mode is used by `0x21`, `0x2c` and
`0x74` only; of `0x21` and `0x2c` exactly one is in use, the one `TREE_HASH` names, and the other
is reserved. No fixed or keyed entry may be given a body length of 100 (the hash-to-point
coincidence length, §3.1), 304 or 368 (the lengths system A's unframed leaf public-input hash
has as a framed body under 0.3 and under 0.4, §3.3, Appendix A.1; SPEC-110, SPEC-144). The
separation of framed calls from one another rests on the `id` byte and, for one `id`, on its one
length and layout (§3.3); a test (`registry_lengths_and_length_separation`) checks every output
length and reserved length.

### 3.3 Separation of every call (SPEC-61, SPEC-134, SPEC-143, SPEC-151, SPEC-152)

Every Keccak-based function evaluated anywhere in Yugen is in one of these classes, and so is
every other hash a wallet, a node or a proof system evaluates on Yugen data (since 0.4's
review, SPEC-151: the table is exhaustive, and a call that is in no row is a defect of this
section). Lengths are of the whole input, in bytes, at 0.4's lengths (48-byte binding digests,
80-byte proof salts).

| Class | Function | Input |
|---|---|---|
| framed (tree nodes included since 0.4) | SHAKE256 | `Yg 00 id body`, §3.1, 4 + body bytes; first byte `0x59` |
| Falcon (`yugen-falcon` v1) | SHAKE256 | `"YugenFalconKeyV1" || seed` and `"YugenFn1024KeyV1" || seed` (48 bytes), `"YugenFalconSigV1" || 0x0f || "YugenTransferV1" || transfer_hash` (**80 bytes** since 0.4), hash-to-point `nonce || m` (104 bytes) |
| | SHAKE256 (signing stream) | `"YugenFalconRngV1" || sk(1,281) || m(64)` (**1,361 bytes**) and `"YugenFn1024RngV1" || sk(2,305) || m(64)` (**2,385 bytes**): the nonce, then a 56-byte sampler seed per signing attempt (§4.4) |
| | SHAKE256 (`fn-dsa` 0.3.0 internals, pinned in `yugen-falcon`) | key generation's generator `SHAKE256(ks')` on the first 32 bytes `ks'` of the key-seed stream (**32 bytes**); the sampler's generator `SHAKE256(seed)` on each 56-byte sampler seed (**56 bytes**). Both inputs are secret stream output; the `SHAKE256x4` form is not compiled in (`yugen-fn-dsa-kgen`, `yugen-fn-dsa-sign`) |
| | SHAKE256 (self-test) | `SHAKE256(pk)[0..32]` and `SHAKE256(sig)[0..32]` of the fixed self-test key and signature: **897 and 666 bytes** (Falcon-512, first bytes `0x09`, `0x39`), **1,793 and 1,280** (Falcon-1024, `0x0A`, `0x3A`); compared only with constants of the build (§4.4) |
| hybrid transport (§17.7) | SHAKE256, framed | `transport-kem` (`0x93`), a framed call like any other; X25519 itself evaluates no hash |
| proof salts and masks (A-11) | SHAKE256, unframed | system A's generator `SHAKE256(seed(64) || tag(8) || LE64(a) || LE64(b))` (**88 bytes**), seed fresh per proof from the operating system; system B's generator is its own (A-11) and is to be listed here with its length before the release that builds it |
| ML-KEM-1024 (FIPS 203, inside §4.3 and §10; to be verified against FIPS 203) | SHA3-256 `H` | `ek` (1,568 bytes) |
| | SHA3-512 `G`, SHAKE128 `XOF` | capacity 1,024 and 256: other sponges |
| | SHAKE256 `J`, `PRF_eta` | `z || c` (32 + 1,568 = 1,600 bytes), `s || b` (33 bytes) |
| proof system A (Appendix A.1) | Keccak-256 (padding `0x01 … 0x80`, no domain bits) | the bundle programs' statement wrappers, the IVs, the spBCS challenge inputs, Merkle leaves and nodes inside a proof |
| | SHAKE256, unframed | the leaf program's public-input hash `E_A(pi)`: the 345 bytes of `pi` in another order and a 27-byte tag, **372 bytes** (0.4 layout, A.1; 308 under 0.3) |
| | SHAKE256, unframed | spBCS stream points `tag(16) || u(32) || s(80)`, tag `0x13` and fifteen zero bytes as built, **128 bytes** (A.3) |
| proof system B (Appendix A.2, A.3) | SHA-256 (challenge inputs, the statement identifier; and the Merkle trees of the SHA-256 build); BLAKE3 in its `derive_key` mode for the Merkle trees of the category 1 row (SQ-48, A.3) | other functions; nothing is separated or compared |
| | SHAKE256, unframed | spBCS stream points `0x23 || u(32) || s(80)`, **113 bytes** (A.3) |

**Framed calls among themselves.** Calls with different `id` differ in byte 3; calls with the
same `id` have one mode, one output length and, in the fixed, keyed and tree-node modes, one body
length and one field layout; variable calls are length-prefixed. Since 0.4 this covers the tree
nodes: `node`, `node-b` and `reg-node` are framed calls with their own `id`, and two levels of one
tree differ in byte 4. The 0.3 argument that separated the SHA3-256 tree nodes from every SHAKE256
call by the padding domain is no longer needed for Yugen's own calls; it still separates ML-KEM's
SHA3-256 `H` from every SHAKE256 call (`M || 1111` against `M' || 01` before the padding `10*1`
needs `|M| + 4 = |M'| + 2` bits, impossible for byte strings).

**Separation by first byte and by length (checked for 0.4).** The unframed SHAKE256 inputs are
not framed, so their separation from the framed calls and from each other rests on their first
bytes and their lengths. Each pair, at 0.4's lengths:

| Pair | Separated by |
|---|---|
| framed (first byte `0x59`, second `0x67`) against Falcon's labelled calls | byte 1: Falcon's labels begin `0x59 0x75` (`Yu`) |
| framed against the spBCS stream points | byte 0: `0x13` (A) and `0x23` (B) against `0x59` |
| framed against hash-to-point (104 bytes) | content only: a variable-mode call on 92 bytes can coincide (§3.1, SPEC-51); no fixed or keyed body is 100 bytes, and §3.2 forbids one |
| framed against `E_A(pi)` (372 bytes, first byte that of `anchor_root`) | content only: equal inputs need `anchor_root` to begin `59 67 00 id` and either a fixed or keyed body of 368 bytes (none; §3.2 forbids one) or, for a variable entry, root bytes 4 to 11 equal to `LE64(360)`. For a statement a node accepts these are 96 bits of a note-tree root nobody chooses; a prover can choose P1 of a statement it never submits (a leaf proof for any `pi` it likes), and then the coincidence is reachable, but harmlessly: nothing compares an `E_A` output with a framed output (SPEC-147) |
| framed against Falcon's signing stream (1,361, 2,385), self-test hashes (897, 666, 1,793, 1,280) | byte 1 (`Yu` labels) or byte 0 (`0x09`, `0x0A`, `0x39`, `0x3A` against `0x59`) |
| framed and every other class against `fn-dsa`'s generators (32, 56) and system A's salt generator (88) | content only: their first bytes are secret (stream output or a fresh operating-system seed); their outputs are secret and compared with nothing |
| framed against ML-KEM's `J` (1,600) and `PRF_eta` (33) | content only: their first bytes are secret outputs of SHA3-512 or `PRF_kem-seed` (as 0.3) |
| hash-to-point (104) against the stream points (128, 113), `E_A(pi)` (372), `J` (1,600), `PRF_eta` (33), Falcon's labelled calls (48, 80, 1,361, 2,385), the self-test hashes (897, 666, 1,793, 1,280), the secret-seeded generators (32, 56, 88) | length: all distinct |
| stream point A (128) against stream point B (113) | length, and byte 0 |
| stream points against `E_A(pi)`, `J`, `PRF_eta`, the labelled Falcon calls | length: 128 and 113 against 372, 1,600, 33, 48, 80 |
| `E_A(pi)` against `J`, `PRF_eta`, the labelled Falcon calls | length |

Since 0.4.5 two framed calls are added (`nonce`, fixed, 33 bytes; `slim`, variable) and one
length changes (`tag`, 69 to 44 bytes, 48 with the frame); all are framed, so their separation is
by `id` (the paragraph above), and none of 33, 44 or 48 bytes is a reserved length. Checked for
0.4.5 against the table above: no unframed length changes.

What the length rule asks of later revisions. The check above is exactly where a tag length, a
salt length or a public-input length can break separation: under 0.3's 64-byte proof salt an
8-byte tag in system A's stream point (its lead decision Q1) would make it 8 + 32 + 64 = 104 bytes,
the length of Falcon's hash-to-point input, whose first byte is a random nonce byte, so neither
length nor first byte would separate them (`yugen-proofs` `docs/qrom-compilation.md` §2.8, finding
O-65 there). System A builds 16-byte tags and this specification fixes them (A.3). Rule for later
revisions: a change to any length in this table is checked against every other length in it, in
the same release, and the check is recorded here.

None of the content-only coincidences gives anything: no output of a Falcon, ML-KEM or proof-system
call is compared with, or substituted for, a framed hash. Rule for later revisions (SPEC-51,
SPEC-61, SPEC-110): no construction may compare a framed hash with an output of a Falcon, ML-KEM
or proof-system internal call, and a new tag length for a system A leaf program needs its own
reserved body length in §3.2.

**Keccak-256 against every other class.** Keccak-256(`M`) is the sponge KECCAK[512] on `M` with
no domain bits; SHAKE256 appends `1111` and SHA3-256 `01` before the same padding. Equal padded
strings would need `|M| = |M'| + 4` or `|M| = |M'| + 2` bits, impossible for byte strings, so no
Keccak-256 call absorbs what any SHAKE256 or SHA3-256 call absorbs (as 0.3). Its separation from
system A's other Keccak-256 calls is system A's own (Appendix A.1, rule A-5).

**Other hot calls of the statement.** At 0.4's lengths `cm` is 176 bytes (two permutations, as
before), `nf` 132 bytes (one), `nkc`, `leaf`, `rho` 36, 52 and 37 bytes (one each), `exit-tag` 84
(one), `reg-leaf` 68 (one), a T1 node 232 (two), a T1b or registry node 112 (one). The 48-byte
fields of `cm` start at offsets 48 and 96 of its input (after the frame, `LE32(asset)`, `LE64(v)`
and the 32-byte `auth_d` at 16), so `nkc` and `rho` are on 16-byte cells; the misaligned 36- to
84-byte calls run at most twice per spend and keep the one framing (SPEC-61).

## 4. Keys

### 4.1 Seed, master key, account key

The wallet seed is a byte string of 32 to 64 bytes **carrying at least `SEED_ENTROPY_MIN_BITS`
= 256 bits of entropy** (SPEC-138). Length is not entropy: every key below is a function of the
seed, so a seed of `b` bits of entropy is found by a `2^b` search and caps every derived key, the
ML-KEM decapsulation keys and the spend secrets included, at that level; 128 bits is NIST
category 1 by key search, whatever the other parameters.

Wallet rules (seed entropy):

1. A wallet MUST NOT **generate** a seed with less than 256 bits of entropy: 32 or more bytes
   from a cryptographically secure generator, or a 24-word BIP-39 mnemonic (BIP-39's 11 bits a
   word less the checksum, `11w − 11w/33`: 256 bits at 24 words, 192 at 18, 128 at 12; from
   memory of BIP-39, not a FIPS document).
2. A wallet that **imports** a seed it knows to carry less (a 12- or 18-word mnemonic, or a
   declared entropy below 256) MUST either refuse it or accept it only under a permanent label,
   shown wherever the wallet shows its addresses or balances, that its privacy and spend
   authority are at NIST category 1 (or the category its entropy gives); it MUST NOT present such
   a wallet as category 5.
3. The verdicts are fixed by `keys.json` (kind `seed-entropy`: `full`, `labelled-category-1`,
   `refused`).

```
sk_m = Hvar_master(seed)
sk_a = PRF_acct(sk_m, network || LE32(account))
```

`account` is a 32-bit account number. Every derivation in this section is a hash of a secret,
so every path is hardened: no public derivation exists.

### 4.2 Account-level keys

```
nk        = PRF_expand(sk_a, 0x01)      nullifier key
ovk_view  = PRF_expand(sk_a, 0x02)      outgoing viewing key
rsk       = PRF_expand(sk_a, 0x03)      note randomness, package coins, fillers, dummy seeds
ivk_req   = PRF_expand(sk_a, 0x04)      payment-request secrets
dkm       = PRF_expand(sk_a, 0x05)      ML-KEM seed master
rkm       = PRF_expand(sk_a, 0x06)      recovery-key master
saltm     = PRF_expand(sk_a, 0x07)      salt master
delm      = PRF_expand(sk_a, 0x08)      record deletion-token master
falcon_seed = PRF_falcon-seed(sk_m, network || LE32(account))
```

`falcon_seed` is derived from `sk_m` under its own identifier, not from `sk_a`: it is a separate
path, and no other key shares an ancestor below the master key with it. It is the seed of scheme
`0x01`. A later scheme `s ≥ 0x02` (§19) has its own path with the scheme in it:

```
falcon_seed_s = PRF_falcon-seed-s(sk_m, network || LE32(account) || s || LE32(group))
```

so one account's keys of two schemes share no derivation below the master key. `group` is 0 for
the account's one key; a wallet that gives an address group its own key (§19 item 1, a wallet
option) numbers the groups from 1 and derives each group's key with its number, so every key is a
function of the seed and is found again on restore by scanning groups as §9.3 scans requests
(SPEC-150; 38 bytes and no group in the first 0.4 text).

### 4.3 Address identifiers and per-address keys

An address identifier `d` is 7 bytes: `kind || LE32(a) || LE16(b)`.

| Kind | Byte | `a` | `b` | Use |
|---|---|---|---|---|
| static | `0x00` | index `n` | 0 | a reusable address, published as a short address (§12) |
| request | `0x01` | issue day | counter `c` | the one address of payment request `(day, c)` (§9) |
| internal | `0x02` | index `n` | 0 | change; never shown to anyone |

Every request has its own address, so two requests, or a request and a static address, share
no on-chain or off-chain value (R-6). Per address:

```
nk_d    = PRF_nk-d(nk, d)
nkc_d   = H_nkc(nk_d)
rk_d    = PRF_rk-d(rkm, d)                recovery key
rkh_d   = H_rk(rk_d)
salt_d  = PRF_salt-d(saltm, d)
kem_d   = PRF_kem-seed(dkm, d || 0x00)    FIPS 203 seed d
kem_z   = PRF_kem-seed(dkm, d || 0x01)    FIPS 203 seed z
(ek_d, dk_d) = ML-KEM-1024.KeyGen_internal(kem_d, kem_z)    FIPS 203, algorithm 16
del_token_d  = PRF_del-token(delm, d)
```

`ek_d` is 1,568 bytes and `dk_d` 3,168 bytes in the FIPS 203 encodings at the ML-KEM-1024
parameter set (since 0.4, SPEC-137; ML-KEM-768 before; sizes **to be verified against FIPS 203**:
they are taken from the `ml-kem` crate and NIST's ACVP-Server ML-KEM-1024 vectors, which the
reference passes, `tests/acvp_ml_kem.rs`, not from the standard's text). `nkc_d` is 48 bytes
(SPEC-133). Only static addresses use `ek_d`, `dk_d` and `del_token_d`.

### 4.4 The Falcon key

The spend authority is one Falcon-512 key pair per account, produced by `yugen-falcon` scheme
version 1 from `falcon_seed`:

```
(sk, pk) = yugen_falcon::keygen_from_seed(falcon_seed)
```

which seeds its pinned, integer-only key generation with
`SHAKE256("YugenFalconKeyV1" || falcon_seed)[0..32]`. The scheme is round-3 Falcon-512 with the
padded encoding, the scheme the node lines verify for `OP_CHECKPQSIG`; it is not the FIPS 206
draft (SPEC-4).

| Object | Bytes | Layout |
|---|---|---|
| public key `pk` | 897 | `0x09`, then the 512 coefficients of `h`, 14 bits each, most significant bit first |
| signing key | 1,281 | `0x59`, then `f`, `g` at 6 bits per coefficient and `F` at 8 bits |
| signature | 666 | `0x39`, 40-byte nonce, compressed `s2`, zero padding |

`pk` is never the key of a transparent address and is never exported, shown or placed on chain.

Wallet rules:

1. **One signer.** A Yugen Falcon key is signed with only by (a) `yugen-falcon` at scheme
   version 1 (`sign_digest_deterministic`), or (b) a signer that draws a fresh uniformly random
   40-byte nonce for every signature. Any other deterministic signer is forbidden: two
   different samplers signing one digest with one nonce publish two short preimages of the same
   point, which reveals the key. This binds offline signing devices.
2. **Self-test.** A wallet runs `yugen_falcon::self_test()` at start and refuses to derive or
   sign if it fails.
3. **Storage.** A wallet stores the derived key pair encrypted after the first derivation and
   regenerates it from the seed only on restore.

### 4.5 Viewing keys

| Viewing key | Keys | Address table |
|---|---|---|
| Full | `nk`, `ovk_view`, `ivk_req`, `dkm` | `d -> auth_d` |
| Outgoing | `ovk_view` | none |
| Incoming | `ivk_req`, `dkm` | `d -> (auth_d, nkc_d)` (`nkc_d` 48 bytes) |

`auth_d` (§5.1) depends on `pk` and on `rk_d`, neither of which a viewing key may hold, so a
viewing key that recomputes commitments carries a table of `auth_d` for the addresses it
covers and sees exactly those addresses (SPEC-10). `rsk`, `rkm`, `saltm`, `delm` and
`falcon_seed` are never part of a viewing key. An outgoing key reads amounts and internal
address indices from outgoing records (§7.5) and cannot confirm them against commitments.

## 5. Notes

### 5.1 Authorization commitment

```
sig_d  = H_sig(0x01 || pk || salt_d)          0x01 = scheme byte, Falcon-512 as in §4.4 (897-byte pk)
sig_d  = H_sig-1024(0x02 || pk || salt_d)     scheme 0x02, Falcon-1024 (1,793-byte pk), §19; not enabled
auth_d = H_auth(rkh_d || sig_d)
```

`sig_d` hides `pk` behind a per-address salt, so `auth_d`, `sig_d` and a revealed `rk_d` of one
address say nothing about another address of the same wallet. The hash-only exit (§13.1)
reveals `rk_d` and `sig_d`, never `pk` (R-5). The scheme byte is the upgrade path to a later
signature scheme: a new scheme is a new byte value, its own key-hash identifier (the key lengths
differ, so `sig` and `sig-1024` are separate entries of §3.2), a new statement circuit and new
addresses. §19 specifies scheme `0x02` in full.

### 5.2 Note and commitment

A note is `(asset, v, auth_d, nkc_d, rho, rcm)`: `asset` a 32-bit identifier, `v` a 64-bit
value in zatoshi (YEC) or cents (YED), `auth_d` and `rcm` 32 bytes, `nkc_d` and `rho` 48 bytes
(SPEC-133). `cm` is 48 bytes.

```
cm = H_cm(LE32(asset) || LE64(v) || auth_d || nkc_d || rho || rcm)
```

### 5.3 Nullifier

```
nf = PRF_nf(nk_d, rho || cm)                  a real note
nf = H_nf-dummy(dx)                           a dummy spend (§5.6)
```

The two forms use different identifiers, so no dummy spend can emit the nullifier of any note,
whoever knows that note's `nk_d`, `rho` and `cm` (R-1).

### 5.4 `rho` of an output

```
rho_j = H_rho(nf_1 || j)        j = 1, 2
```

`nf_1` is the transfer's first nullifier. It is unique on chain, and `rho_j` is 48 bytes, so two
outputs share a `rho` only through a collision of `H_rho` (2^192 work, category 4; §18). This
matters because a dummy spend's `nf_1 = H_nf-dummy(dx)` has `dx` as free witness (§5.6 is a
wallet rule the circuit does not check): two transfers to one address with the same `v`, the
same `rcm` (not constrained) and colliding `rho` would create one commitment at two positions
with one nullifier, and a recipient that credited both would lose one (finding R-2 of the
referee report on the security profile: a Faerie-gold route through `H_rho`; Original, the Ycash
developers, 2026). Every transfer has two nullifiers, real or dummy.

**Credit-once rule (wallet and host rule, SPEC-136).** A wallet, and a host or service that
credits incoming notes (an exchange crediting deposits), credits a commitment at most once: at the
earliest applied position at which it appears (§7.8). An applied output whose `cm` equals a
commitment already applied earlier is never credited; it shares the earlier note's nullifier, so
at most one of the two can ever be spent. Together with `rho` at 48 bytes this closes R-2 twice
over: the rule makes the attack harmless whatever the hash, and the length makes it infeasible.

### 5.5 `rcm`

Two derivations; the statement constrains neither.

**Payment request** (§9), with request secret `k` and the request's `asset`:

```
rcm = PRF_rcm-req(k, LE32(asset) || nf_1 || j)
```

**Static address and change**:

```
rid       = H_rid(auth_d || nkc_d)                     recipient identifier
memo_hash = Hvar_memo(memo)                            memo: 0 or 512 bytes
rseed     = PRF_rseed(rsk, nf_1 || j || LE64(v) || rid || memo_hash)
rcm       = H_rcm(rseed)
```

`rsk` is the sender's. A change note is a note to one of the sender's internal addresses with
the empty memo (zero bytes), so a wallet restored from seed rebuilds it (§7.5). The asset is
not an input: version 0 has one asset, and `rseed` already depends on the commitment-unique
`nf_1 || j`.

### 5.6 Dummy spends

A transfer always has two spends. A spend that consumes no note is a dummy:

```
dseed = PRF_dseed(rsk, LE32(anchor_height) || LE32(c))
dx    = PRF_dummy(nk, dseed)
nf    = H_nf-dummy(dx)
```

`c` is a 32-bit counter; wallet rule: the smallest value not yet used with that anchor height,
starting at 0. A dummy has value 0 and no commitment, tree path or address. Its nullifier
enters the nullifier set like any other. The wallet re-derives it from the seed and the anchor
height.

## 6. Note tree

An append-only Merkle tree of 2^40 leaves with 48-byte nodes, hashed by **`TREE_HASH`**, a named
parameter (SPEC-134). Its function is fixed: framed SHAKE256 with a 384-bit output (§3.1), a FIPS
202 function. **Its shape is T1 (4-ary, depth 20), fixed since 0.5.0 (SPEC-206)**: task F-2 of
`yugen-proofs` `docs/decision-security-profile.md` revision 2 is closed by the lead agent on both
systems' measurements (system B indifferent between the shapes; system A's T1b costs about 12 % more
committed words in mode 0). T1b (binary, depth 40) stays fully specified below as the **recorded
alternative**; its vectors (`tree.json` kinds `t1b-*`, `statement_t1b.json`) are kept and are
**not consensus**. Every note ever made is hashed under T1.

```
leaf(cm)          = H_leaf(cm)                           48 bytes in, 48 out (both shapes)
E_0               = H_yugen-empty()                      the empty leaf (both shapes)
```

**T1: 4-ary, depth 20.** Level 0 holds leaves, level 20 is the root.

```
node(l, c0..c3)   = Hnode_node(l, c0 || c1 || c2 || c3)
                  = SHAKE256(59 67 00 21 || l || 0^11 || c0 || c1 || 0^24 || c2 || c3)[0..48]     l = 1..20 (§3.1)
E_l               = node(l, E_{l-1}, E_{l-1}, E_{l-1}, E_{l-1})
```

- A node at level `l` has four children at level `l - 1`, in index order.
- **Path.** The path of `pos` is, for each level `l = 1..20`, the three siblings of the node on
  the way up, in increasing child index (60 values of 48 bytes, 2,880 bytes). With digit
  `g_l = (pos >> 2(l-1)) & 3`:

```
cur_0 = leaf(cm)
cur_l = node(l, children),  children[g_l] = cur_{l-1},
                            the other three = path[l][0..3] in increasing index
Root(leaf, pos, path) = cur_20
```

**T1b: binary, depth 40.** Level 0 holds leaves, level 40 is the root.

```
nodeb(l, a, b)    = Hnode_node-b(l, a || b)
                  = SHAKE256(59 67 00 2c || l || 0^11 || a || b)[0..48]                            l = 1..40 (§3.1)
E_l               = nodeb(l, E_{l-1}, E_{l-1})
cur_0 = leaf(cm)
cur_l = nodeb(l, cur_{l-1}, path[l])  if bit (l-1) of pos is 0
      = nodeb(l, path[l], cur_{l-1})  if it is 1
Root(leaf, pos, path) = cur_40                                   path: 40 values of 48 bytes, 1,920 bytes
```

| | T1 | T1b |
|---|---|---|
| Keccak-f a level / a spend's path | 2 / 40 | 1 / 40 |
| path bytes a spend (and in the exit reveal) | 2,880 | 1,920 |
| children per node, alignment | 4; at 16, 64 of block 1 and 0, 48 of block 2 | 2; at 16, 64 |
| `pos` digits in a circuit | 20 base-4 digits (or one-hot selectors) | 40 direction bits |
| path record of §17.3 | 3,840 bytes | restated (levels 7 to 16 of the binary tree) by the release that chooses T1b |

Rules for both shapes:

- **Append order.** Commitments are appended in block order: transactions in block order,
  transfers in transaction order, `cm_1` then `cm_2`. Only applied outputs are appended (§7.8).
  The funded canary note is leaf 0 (§13.2).
- The leaf at position `pos` (0 ≤ pos < 2^40) is `leaf(cm)` of the `pos`-th appended commitment;
  a position not yet filled holds `E_0`. A subtree with no filled leaf has root `E_l`.
- The root of the tree with no leaves is `E_20` (T1) or `E_40` (T1b). The Yugen tree root at any
  height below the activation height is that root; no transfer may anchor there (§8.1).
- §11.3's C5 reads `Root` of the shape in force; a statement vector carries a path of the shape
  of its file (60 or 40 siblings).
- **Position selectors (SPEC-147).** A circuit that places `cur_{l-1}` among a node's children by
  selectors rather than by computing with the digit `g_l` (or bit) itself MUST constrain them to
  be the digit: in T1, four selectors `s_{l,0..3}` per level, each boolean, with `Σ_k s_{l,k} = 1`
  and `Σ_k k·s_{l,k} = g_l`, and `pos = Σ_l g_l · 4^(l−1)` with each `g_l ∈ {0, 1, 2, 3}`; in T1b
  (and for the registry, C11) one boolean per level with `pos = Σ_l b_l · 2^(l−1)`. All-zero
  selectors would drop `cur_{l-1}` from the node, so the root would no longer depend on the leaf
  and any `cm` would pass C5; two selectors set at one level would put `cur_{l-1}` twice. The
  derived form (selectors computed from the digits of `pos`, which C2 range-checks) meets this by
  construction.

**The alternatives not in this parameter** (`yugen-proofs` `docs/decision-security-profile.md`
revision 2 §3.5; the referee report §5): T1c (SHA-384, binary: no SHA-512 circuit in system A's
VM), T2 (TurboSHAKE256, 4-ary, two 12-round permutations: not a FIPS function, needs a 12-round
circuit in system A), T3 (Keccak-f[1600] at capacity 384, rate 152, ternary, depth 26: not a FIPS
function). Under that record a non-FIPS sponge is taken only if F-2's counts and system B's
measured `2^18` footprint show that no FIPS shape meets the phone limit, and then as a recorded
exception with its own review item. **What the circuit teams count for F-2:** for T1 and T1b, in
each system and each mode, (i) system B: AND rows and committed words of the whole leaf statement
at 0.4's lengths (the tree, and `cm`, `nkc`, `rho`, the 48-byte public words), the stack size it
needs, and its prover's peak footprint at that size (through the heavy slot); (ii) system A: VM
cycles, KECCAK-table words and committed words of the leaf program with the node layout of §3.1
(the cell alignment as specified), and the stack size; (iii) both: the leaf proof's size at the
profile's rows and salts (A-9, A-10), which restates `LEAF_PROOF_MAX_A`, `LEAF_PROOF_MAX_B`
(§16.2). T2 and T3 are counted only if both FIPS shapes miss E1. **F-2's outcome (SPEC-206):** both
FIPS shapes meet E1; System B's counts are indifferent to the shape; System A's T1b takes about 12 %
more committed words in mode 0 (`yugen-proof-a` `bench/results/f2-t1b-20261120.txt`; System B
`yugen-proof-b2` `bench/results/f2-t1b-b-20261120T1212Z.txt`), so T1 is chosen; T2 and T3
were not counted.

## 7. Transfers

### 7.1 Encoding

A transfer is the following bytes, in this order. The first nine fields are always present
and total exactly 232 bytes (200 before 0.4; `cm` is 48 bytes since 0.4).

| # | Field | Bytes | Content |
|---|---|---|---|
| 1 | `fee_class` | 1 | `log2(m)`: 0, 1, 2 or 3 for `m` = 1, 2, 4, 8 |
| 2 | `anchor_slot` | 1 | `(anchor_height / 16) mod 256` (§8) |
| 3 | `flags` | 2 | `LE16`, bits below |
| 4 | `nf_1`, `nf_2` | 64 | nullifiers |
| 5 | `cm_1`, `cm_2` | 96 | output commitments, 48 bytes each |
| 6 | `otag_1`, `otag_2` | 16 | outgoing tags, 8 bytes each (§7.5) |
| 7 | `orec_1`, `orec_2` | 24 | outgoing records, 12 bytes each (§7.5) |
| 8 | `itag_1`, `itag_2` | 12 | incoming tags, 6 bytes each (§7.6) |
| 9 | `iamt_1`, `iamt_2` | 16 | incoming amount fields, 8 bytes each (§7.6) |
| 10 | `value_balance` | 8 | `LE64s`; present iff flag `VB` |
| 11 | `pkg_1` | 1,674 or 2,186 | `LE16(pkg_bucket)` (§17.4), then the note package of output 1 (§10); present iff flag `PKG1` |
| 12 | `pkg_2` | 1,674 or 2,186 | the same for output 2; present iff flag `PKG2` |

| Flag | Bit | Meaning |
|---|---|---|
| `PKG1` | 0 | `pkg_1` is present |
| `PKG2` | 1 | `pkg_2` is present |
| `PKG1_MEMO` | 2 | `pkg_1` holds the long package (2,184 bytes; the field is 2,186); requires `PKG1` |
| `PKG2_MEMO` | 3 | `pkg_2` is the long form; requires `PKG2` |
| `VB` | 4 | `value_balance` is present |
| `CANARY` | 5 | the anchor root is the canary root (§13.2) |
| `LEAFFEE` | 6 | the fee includes `LEAF_PROOF_FEE` (§16.1); a leaf transfer MUST set it |
| `CANARY_A` | 7 | a system A canary claim: the anchor root is `root_A` (§13.2.1) |
| `CANARY_B` | 8 | a system B canary claim: the anchor root is `root_B` (§13.2.1) |
| `SCHEME2` | 9 | the spends are authorised under scheme `0x02`, Falcon-1024 (§19); **reserved: MUST be zero until the release that enables scheme `0x02`** (SPEC-139) |
| | 10 to 15 | MUST be zero |

`value_balance` is positive when value leaves the pool (a withdrawal) and negative when value
enters (a deposit). A decoder MUST reject: `fee_class > 3`; a reserved flag bit; a memo flag
without its package flag; a `pkg_bucket` of `2^PKG_BUCKET_BITS` or more; more than one of `CANARY`, `CANARY_A`, `CANARY_B`; `VB` set with `value_balance = 0`; `value_balance < −MAX_MONEY` or
`value_balance > MAX_MONEY`, compared as signed integers (SPEC-52); `nf_1 = nf_2` (SPEC-38); a
length that is not exactly the one the flags imply. A transfer without `VB` has value balance 0. The range check never takes an absolute value:
`|−2^63|` is not a 64-bit integer, and a check written `abs(value_balance) ≤ MAX_MONEY` wraps to
a negative number in two's complement and accepts it (SPEC-52).

The fee of a transfer is `fee = BASE_FEE × 2^fee_class`, plus `LEAF_PROOF_FEE` if flag
`LEAFFEE` is set (§16.1, SPEC-81). The flag is among the hashed flags (§7.3), so the fee is
signed and proven: P4 is this `fee`.

### 7.2 Context

A transfer is interpreted with values that are not among its own bytes:

| Value | Source |
|---|---|
| `BRANCH_ID`, network byte | chain parameters; `BRANCH_ID` is the consensus branch identifier in effect at the height of the block that holds the transaction: §2's value from Yugen's activation, and each later network upgrade's own from its activation height (since 0.4.2, SPEC-163; every network upgrade has a `BRANCH_ID` no earlier one used, §13.2.1) |
| `anchor_height` | resolved from `anchor_slot` and `h` (§8) |
| `anchor_root` | the note-tree root at `anchor_height` (48 bytes); the canary root if flag `CANARY` is set |
| `anchor_block_hash` | since 0.4 (SPEC-135): the hash of the block at height `anchor_height`, 32 bytes, **exactly `SHA-256(SHA-256(header))`** with `header` the block header's consensus serialization (`nVersion`, `hashPrevBlock`, `hashMerkleRoot`, `hashLightClientRoot`, `nTime`, `nBits`, `nNonce`, then the Equihash solution with its compact-size length; Ycash v4.5.0 `src/primitives/block.h:43`–`51` and `CBlockHeader::GetHash`, `block.cpp:13`), **in the byte order the digest outputs it**: the order the consensus code stores a `uint256` and the order a block's `hashPrevBlock` field carries on the wire. RPC, block explorers and logs print these 32 bytes **reversed**; a C++ or Rust node line that takes the hash from its display form must reverse it (SPEC-154); **32 zero bytes** for a transfer with flag `CANARY`, `CANARY_A` or `CANARY_B` |
| `reg_root` | the exit-registry root at `anchor_height` (§13.1.4), 48 bytes |
| `vout` | the consensus serialization of the enclosing transaction's transparent output vector (compact size count, then each output) |

A transaction holds at most one leaf transfer, or one bundle (§15), never both. For a
**bundled transfer** the context is taken from its bundle (§15.3): `anchor_height` and the two
roots from the bundle's anchor table, and `vout` is the transfer's own output vector, listed
with it in the bundle (§15.5). Every byte of the transfer hash is the same for a transfer
whether it is mined as a leaf transfer or in a bundle, so one signature and one pair of wallet
proofs serve both routes (SPEC-77); the bundle's anchor table carries the block hash with the
roots (§15.1).

### 7.3 Transfer hash

```
tout_hash  = Hvar_tout(vout)       if VB is set, else 32 zero bytes
pkg_hash_j = Hvar_pkg(pkg_j)       if PKGj is set, else 32 zero bytes; pkg_j is the whole field, bucket included

transfer_hash = H_transfer(
    LE32(BRANCH_ID)        4
 || network                1
 || fee_class              1
 || LE16(flags)            2
 || LE32(anchor_height)    4
 || anchor_root           48
 || anchor_block_hash     32      the context's value (§7.2): zero for a canary claim
 || nf_1 || nf_2          64
 || cm_1 || cm_2          96
 || otag_1 || otag_2      16
 || orec_1 || orec_2      24
 || itag_1 || itag_2      12
 || iamt_1 || iamt_2      16
 || LE64s(value_balance)   8      (0 when VB is clear)
 || tout_hash             32
 || pkg_hash_1            32
 || pkg_hash_2            32 )    424 bytes; 48-byte output (SPEC-133)
```

It covers every on-chain byte of the transfer except `anchor_slot`, in whose place it covers
the anchor height and the anchor root: a bundle may re-encode the anchor reference, but no
relay can move a transfer to another anchor height, even when two grid heights have the same
root (SPEC-17). Output order is covered by position. The hash does not cover proofs. Nodes
recompute it from the on-chain bytes and the context.

**Fresh statements (SPEC-135, finding F-1 of the referee report on the security profile).** Every
proof absorbs its statement before its first challenge (§11.1, A-3), so a generic Fiat–Shamir
forgery cannot start before the statement is fixed; it can if the statement is predictable. The
anchor block hash makes every non-canary statement unknown until block `anchor_height` is mined,
through P7. The three cases in which an anchor root is a constant or repeats, and how 0.4 closes
each:

| Case | Why the root is predictable | Closed by |
|---|---|---|
| the root `E_20` (or `E_40`) below activation | a constant of the specification | §8.1: no anchor height below `ACTIVATION_HEIGHT` is valid (a node rule); a transfer can never claim `E_20` |
| the first root after activation, the tree holding only `cm*` (§13.2) | a constant computable from the specification | the anchor block hash: the activation block's hash is unknown until it is mined, and every later anchor block's too |
| a stretch with no applied output (a pause, §13.3.7; a quiet network; a frozen-mode attempt) | the root repeats at every grid height of the stretch | the anchor block hash differs at every grid height, so `m` differs even when the root does not |

So a generic forgery against any statement but a canary claim must be found after its anchor
block exists, inside the anchor window: for everyone, within `ANCHOR_WINDOW − 1` = 95 honest
blocks of the anchor block (it must be mined by height `anchor_height + 96`), and for a miner that
can win a reorganisation, within the longer bound below. **Canary claims stay precomputable on
purpose**: their roots (`root*`, `root_A`, `root_B`, `root_R`) are constants and their transfer
hashes cover 32 zero bytes, not the block hash, so a forger with bounded parallelism finds a
canary forgery cheaper than a real one, and the incentive points at firing (§13.2). The miner of
block `anchor_height` learns the block hash one block early; that is inside the window. A miner
that withholds the block it found at `anchor_height` (selfish mining) knows its hash for as long
as it withholds it, and so can search for a forgery against that anchor for longer than the 95
honest blocks the window gives everyone else: a window stretched by the withholding time, which
costs the miner the risk of losing the block to an honest one, and which, with every other gain
from withholding or reorganising, is bounded by SPEC-160 below. §18.1 states what this does to (S)
(SPEC-155).

**The forging miner's window under reorganisation (SPEC-160; model finding A-1).** Validity is by
height (§8.1), not by the time at which a block arrives: a miner able to win a reorganisation of
depth `d ≤ REORG_DEPTH_MAX` can mine a transfer anchored at `h_a` at height `h_a + ANCHOR_WINDOW`
up to `d` blocks after the honest chain has passed that height, and one that withholds blocks
gains likewise. So a generic forgery against a fresh statement must be found within

```
ANCHOR_WINDOW + REORG_DEPTH_MAX − 1 = 96 + 99 − 1 = 194 honest blocks of its anchor block
```

(95 for a party that cannot win a reorganisation), at the cost of out-mining the honest network over
the replaced stretch. That is the bound; it is counted in honest blocks because the attacker's own
abandoned blocks are time in which no honest block came. Withholding block `h_a` itself adds
nothing beyond it. The forgery must still be computed after the anchor block exists: the hash of
block `h_a` is in `m` (P7), and a reorganisation lengthens the time after it, never moves the start
before it, so statements stay fresh (SPEC-135) and the soundness argument of §18.1 holds with 194
blocks in place of 95. No consensus change follows: refusing such transfers would need a node to
remember a chain it left, which is not consensus state. Below half the hash rate the race of depth
`d` succeeds with a probability falling exponentially in `d` (the Nakamoto race, from memory; not
derived here).

*Informative example (the models' trace, `ANCHOR_WINDOW` 3, depth 2; `vectors/anchor.json` kind
`forgery-window-trace`).* The attacker publishes `h_a`; honest blocks follow at `h_a + 1` to
`h_a + 4` (the window closes for everyone at `h_a + 3`); the attacker, forked after `h_a + 2`, mines
the forgery at `h_a + 3` and two more blocks and releases them, replacing two public blocks: the
forgery had 4 honest blocks of time, against 2 (`3 + 2 − 1` against `3 − 1`). Provenance: Original
(the Ycash developers, 2026; `yugen-models` `models/anchor.py` `Withhold`, `tla/Withhold.tla`,
checked at `ANCHOR_WINDOW` 2 to 4 and depth 0 to 3, attained at every point), unreviewed; selfish
mining as a strategy is folklore of proof-of-work, from memory. A hardware
signer cannot check the block hash, as it cannot check the anchor root (§7.7); the transfer hash
is 48 bytes so that a host that chooses both (a split-custody signer, §4.4) faces a 2^192
collision search (finding R-3 of the referee report, SPEC-133). A transparent signer of a deposit
in a bundle signs `dep_sighash` instead, a 32-byte digest of it (§15.5, §18.2, SPEC-155). Provenance: F-1 and R-3 are
Original (the Ycash developers, 2026; `yugen-proofs` `docs/security-profile-referee.md` §1.3, §2.3,
O-56 and O-58 there), unreviewed.

### 7.4 Signed digest

```
m = SHAKE256("YugenFalconSigV1" || 0x0f || "YugenTransferV1" || transfer_hash)[0..64]
```

`m` (64 bytes) is `yugen_falcon::message_digest(transfer_hash, "YugenTransferV1")`: a 16-byte
label, the context length in one byte, the 15-byte context, the 48-byte transfer hash (80 bytes
in, one Keccak-f; 64 in 0.3). The
Falcon signature of a transfer is on `m`, and `m` is public input P7 of the statement.

### 7.5 Outgoing tags and records

For output `j`, with `epoch = floor(anchor_height / OTAG_EPOCH_BLOCKS)` and a 32-bit counter
`c`:

```
otag_j = trunc_8( PRF_otag(ovk_view, LE32(epoch) || LE32(c)) )
orec_j = ( LE64(v_j) || LE32(info_j) ) XOR trunc_12( PRF_pad(ovk_view, cm_j) )      cm_j 48 bytes
```

- `info_j` is the index `n` of the sender's internal address when output `j` is change, and
  `0xffffffff` otherwise.
- Wallet rule: within an epoch, counters are used in increasing order from 0, one per output,
  output 1 before output 2. Reusing a counter links two of the wallet's own outputs publicly
  (the same `otag` appears twice on chain) and loses nothing.
- Wallet rule (SPEC-180): two devices that hold one seed MUST NOT send from the same account,
  because each would count `c` from 0 in an epoch and repeat the other's tags. Each device sends
  from an account of its own (`(network, account)`, §4); a device that cannot know whether another
  holds the seed (a restore while the old device may still run) starts at an account no device
  has sent from, or treats the account as receive-only until the old device is retired.
- Restore: the wallet computes `otag` for `c = 0, 1, …` in each epoch until `OTAG_GAP`
  consecutive counters are unmatched, opens the record of each match, and for change rebuilds
  the note (§5.5 with its own internal address `n`, the empty memo and `rho_j`) and confirms
  `cm_j`. It credits the note only as an applied output (§7.8).
- The statement does not constrain tags or records.

### 7.6 Incoming tags, amount fields and filler

For an output that pays a payment request with secret `k` and asset `asset` (§9):

```
n_j    = trunc_8( H_nonce(nf_1 || j) )                     public: anyone computes it from the transfer
itag_j = trunc_6( PRF_tag(k, LE32(asset) || n_j) )
iamt_j = LE64(v_j) XOR trunc_8( PRF_val(k, LE32(asset) || nf_1 || j) )
```

Since 0.4.5 (SPEC-184) the tag is keyed by `n_j`, a public 8-byte digest of `nf_1 || j`, instead
of by `nf_1 || j` itself, so that the holder's scan needs 14 bytes per output (`itag_j || n_j`,
the slim slice of §17.1) instead of the whole 60-byte slot. `n_j` is not in the transfer; hosts
compute it, and fillers have one like every output, so it does not separate request outputs from
fillers. Publishing it adds nothing: `nf_1` is public in the transfer and in every slot. Two
payments to one request share a tag only if their `n_j` collide (about `2^-64` a pair; referee
report §1). `iamt`, `rcm` and `rho` keep `nf_1 || j`. Provenance: Original as far as checked (the
Ycash developers, 2026; `yugen-proofs` `docs/design-private-tag-filtering.md` §5, sources
consulted there: [BLMG21], [LT21], `pir-selection.md`).

Since 0.4.4 the tag is per payment (SPEC-176, finding L-1 of `yugen-proofs`
`docs/privacy-elsewhere-review.md`): two outputs paying one request carry tags that, to anyone
without `k`, are unrelated pseudorandom strings like every filler. Before 0.4.4 the input was
`LE32(asset)` alone, so every payment to one request carried the same six bytes and anyone could
link them. The holder finds its payments by scanning the incoming slices (§9.3, §17.1). The
statement does not constrain `itag` (it enters only the transfer hash and so `m`, P7, as bytes);
no circuit changes, at 0.4.4 or at 0.4.5: neither `n_j` nor the tag derivation enters C0 to C11.

For every other output:

```
fill   = PRF_fill(rsk, nf_1 || j)
itag_j = fill[0..6]
iamt_j = fill[6..14]
```

### 7.7 No free bytes

Every byte of a transfer is a function of the wallet's seed, the notes spent, the payment
(recipient, amount, memo), chain data and two counters (R-30): the fee class and the anchor
follow the wallet rules of §7.9 and §8.3, fillers follow §7.6, and package coins follow §10.2.
The counters are the dummy counter `c` of §5.6 (per anchor height) and the outgoing-tag counter
`c` of §7.5 (per epoch); they are wallet state, not seed data, so a host that chooses them could
use them to carry up to 32 bits each. A signer MUST recompute the whole transfer, its
commitments and the transfer hash from the amounts and recipients it displays, and refuse to
sign if any byte differs from what it was handed. Signer rule for counters (SPEC-53): a signer
keeps its own next-counter record per anchor height and per outgoing-tag epoch and signs only
a transfer that uses exactly the next counters, which it then advances; a signer that cannot
keep state refuses any counter at or above `OTAG_GAP` (outgoing tags) or 4 (dummies), which
bounds the channel to `log2(OTAG_GAP)` and 2 bits per field, and restore still finds every
record.

### 7.8 Applied outputs

A transfer is **applied** when its block's validation adds its nullifiers to the nullifier set
and appends its commitments to the note tree. An output is an **applied output** when it was
appended; it then has a tree position. A transfer in a bundle that is skipped (§15.6: a
nullifier already spent, a transparent input that is not available, or a deposit over the
value cap) and a canary claim (§13.2, §13.2.1) are not applied: their bytes are in the block,
their commitments are not in the tree.

- Nodes, indexes and RPCs list only applied outputs, each with its position.
- Wallet rule: a wallet credits a note, incoming or change, only with a membership path from
  its commitment to a committed root (R-7). A tag, record, amount field or package of a
  transfer that was not applied is never credited.
- Wallet and host rule (SPEC-136, §5.4): a commitment is credited at most once, at its earliest
  applied position.

### 7.9 Node rules for a leaf transfer

In a block at height `h`, for each leaf transfer:

1. It decodes under §7.1, with flag `LEAFFEE` set, and the transaction and its proofs are
   within W4 (§16.2): each proof within its system's `LEAF_PROOF_MAX`, the transaction's bytes
   within `LEAF_BYTES_RESERVE`, the whole within `LEAF_RESERVE`.

   1a. The transaction that holds the leaf transfer has no transparent input and no transparent
   output unless flag `VB` is set. If it has no transparent input, its lock time is 0 and its
   expiry height is `h_a + ANCHOR_WINDOW`, with `h_a` the transfer's anchor height (§8.2). (Every
   other field of such a transaction is fixed by §7.1 and by the transfer hash; with a transparent
   input, the inputs' signatures cover the rest.) (0.5.3)
2. `anchor_slot` resolves to an anchor height `h_a` under §8.2.
3. `nf_1 ≠ nf_2` (already enforced by decoding and by C0), and neither is in the nullifier set
   (including earlier in the block, and including nullifiers added by exit reveals).
4. The transaction accounts `value_balance` (already within `[−MAX_MONEY, MAX_MONEY]` by §7.1)
   to the pool's turnstile and to its transparent value balance.
5. `transfer_hash` and `m` are recomputed (§7.3, §7.4).
6. The public-input prechecks of §11.1.1 pass, with `auth_mode` the value in force at `h` (0 at
   launch), and both proofs verify, against the circuit of that mode, for the public inputs of
   §11.1.
7. If no canary flag is set, the transfer is applied (§7.8). If `CANARY` is set, §13.2
   decides; if `CANARY_A` or `CANARY_B` is set, §13.2.1 decides, and rule 6 asks for the proof
   of that one system only.

Fee wallet rule: `m` is the smallest rung that cleared in each of the last 10 blocks (plan §5).
A wallet sets `LEAFFEE` exactly when it makes the transfer for the leaf route (§16.1).

## 8. Anchors

### 8.1 Validity

A transfer with anchor height `h_a`, in a block at height `h`, is valid only if

```
h_a mod 16 = 0   and   1 ≤ h − h_a ≤ 96   and   h_a ≥ ACTIVATION_HEIGHT
```

The last condition is new in 0.4 (SPEC-135): a node refuses an anchor height below the
activation height, so no statement claims the constant root `E_20` (§7.3). Its anchor root is the
note-tree root after block `h_a`, and its anchor block hash the hash of block `h_a`. At most 6 anchor heights are valid at
any `h`. The transfer expires after height `h_a + 96`; expiry is not a field.

### 8.2 Slot

`anchor_slot = (h_a / 16) mod 256`. A node resolves a slot at height `h` to the one valid
anchor height with that slot; if none has it the transfer is invalid. Valid anchor heights at
one `h` are consecutive multiples of 16, so their slots are distinct.

### 8.3 Wallet rule

With the chain tip at height `tip`, every wallet uses

```
h_a = 16 × floor( (tip − ANCHOR_MIN_DEPTH) / 16 )      (0 if tip < ANCHOR_MIN_DEPTH)
```

A wallet makes no transfer while that `h_a` is below `ACTIVATION_HEIGHT`.

### 8.4 Reorganisations (SPEC-154)

Since 0.4 a transfer is bound to its anchor **block**, not only to its anchor root (§7.3): a
transfer or bundle whose anchor block is replaced by a reorganisation is invalid on the new chain
even when the new chain has the same note-tree root at that height (a quiet stretch, §7.3),
because its `m` (P7) covers the old block's hash.

- **Node rule (connection).** After a reorganisation the node evaluates every transfer and bundle
  of the blocks it connects against the new chain's anchor table (§8.2) and block hashes, as
  for any block; nothing is carried over from the disconnected blocks.
- **Mempool rule.** When a block at height `h_a` is disconnected, the node removes from its
  mempool every leaf transfer whose resolved anchor height is `h_a` or more and every bundle with
  a table entry at `h_a` or above, unless the block reconnected at that height has the same hash
  (then nothing changed for them); and it re-checks every remaining entry's anchor heights at the
  new tip (expiry, §8.1). A bundle is never re-anchored by a node: its anchor table is in its
  `bstmt`.
- **Wallet rule (SPEC-159; model finding A-2).** A wallet treats its transfer as dropped when it
  is not on the chain and the block at its anchor height on the chain the wallet follows has
  another hash than the one the transfer committed to, or its anchor has expired (the next block
  is above `h_a + ANCHOR_WINDOW`), whatever a mempool shows; while the chain it follows has no
  block at the anchor height it waits. **While it waits on a transfer that is valid for the next
  block (the chain it follows has the committed block at the anchor height and the anchor has not
  expired) and that its node's mempool does not hold, it submits that transfer again** (SPEC-165,
  model finding A-3: a transfer evicted as expired, or by a disconnect, can be made valid again by
  the disconnect of the block that passed its window or by the return of its anchor block, and is
  then in no mempool; the 0.4.1 wallet waited on it until its anchor expired, a delay of up to
  `ANCHOR_WINDOW` blocks, never a loss). It does not judge "dropped" by its node's mempool: a node
  that does not apply the mempool rule above (a remote or older node) can keep a transfer whose
  anchor block was replaced, and a wallet that waited on that mempool would never make the payment
  again (version 0.4 wrote "a wallet whose transfer was dropped this way"). A wallet makes a
  transfer again at a new anchor **only when every version of the transfer is dropped** (every
  transfer it made spending the same `nf_1`; SPEC-165, worded so since 0.4.3, SPEC-173): after a
  reorganisation and its reversal it can hold several versions, an earlier one valid again while a
  later one is dropped, and re-making then spends a signature and two proofs for nothing (harmless
  for safety, since every version has the same `nf_1`). **A payment carried by several transfers is
  judged transfer by transfer**: one of its transfers on the chain does not hold back another that
  was dropped (model finding A-4: 0.4.2's "every transfer it made for that payment" could be read
  across the transfers of a payment, and the dropped part would then never be paid; `anchor.json`
  kind `wallet-remake-transfers`). A wallet whose transfer is so dropped makes it again at a new anchor:
  it re-signs and re-proves, spending the same notes, so `nf_1` is unchanged and so are every
  value derived from it (`rho_j`, `rcm` of a request payment, the request's tag and amount pad,
  §5.4, §7.6, §9.2) and the request's day (SPEC-62: the day follows the anchor the wallet uses at
  its tip, and a payer re-paying the same request keeps the request's amounts). Only the anchor
  height, the anchor root, the block hash, the outgoing-tag epoch if it changed, and the proofs
  differ. A wallet never re-uses a signature or proof made for a replaced block.
- **Host rule.** A host re-proves a bundle that loses an anchor block, with the wallets' new
  transfers; the old leaf proofs are for other `m` and do not verify under the new context.

Reorganisations deeper than `REORG_DEPTH_MAX` are not accepted (§2), so a transfer older than that
cannot lose its anchor block.

## 9. Payment requests

### 9.1 Format

Request `(day, c)` of a wallet uses address `d = (request, day, c)` (§4.3) and the secret

```
k = PRF_req(ivk_req, d)
```

`day = floor(h_a / DAY_BLOCKS)`, where `h_a` is the anchor height the issuing wallet would use
at its tip (§8.3), not the tip itself (SPEC-62): a payer whose tip is not behind the issuer's
then never finds `a < day` (§9.2), even in the first blocks of a day. `c` is a 16-bit counter
within the day. The request is 122 bytes (106 before 0.4):

| Field | Bytes | Content |
|---|---|---|
| version | 1 | bit 0: the scheme of address `d` (0 for `0x01`, 1 for `0x02`, §19), refused as 1 until scheme `0x02` is enabled; bits 1 to 6: zero (any other value refused); bit 7: `single_payer` (SPEC-150) |
| network | 1 | network byte |
| asset | 4 | `LE32` |
| day | 4 | `LE32` |
| `auth_d` | 32 | of address `d` |
| `nkc_d` | 48 | of address `d` |
| `k` | 32 | request secret |

Its text form is Bech32m (BIP 350) of the 122 bytes with the request HRP of the network.

- `single_payer` is set by default. Wallet rules: a wallet shows a single-payer request as an
  invoice regenerated on every view; a payer pays it once and does not forward it. Whoever
  holds a request can see every payment to it and its amount. Anything meant for publication
  is a static address (R-22).
- Who can link payments to one request (SPEC-176). Since 0.4.4, only a holder of the request
  (its issuer, and anyone the request was shown to): it recomputes each output's tag from `k`
  and `n_j` (since 0.4.5, SPEC-184; `n_j` is public and adds no linkage, §7.6). To anyone else the outputs paying one request are unlinkable through `itag`
  and `iamt`, and the host index publishes no count of them (§17.1). The residual linkage is
  outside the tag: two transfers with the same `nf_1` (a re-made transfer, §8.4) are the same
  payment, and timing and transparent amounts (§18.6) are as for any output.
- The asset is in the request and in the derivations of the tag, `rcm` and the amount pad, so
  a payment in one asset never matches a request for another (R-23).

### 9.2 Paying

A sender MUST refuse a request when any of these holds: a version bit other than bit 7 is set
(bit 0 is accepted only once scheme `0x02` is enabled, and then only if that scheme is accepted
for new notes at the height, §19); the
network is not its own; the asset is not one its statement version supports (`ASSET_YEC` in
version 0); or, with `a = floor(anchor_height / DAY_BLOCKS)` for the transfer's anchor,
`a < day` or `a − day ≥ REQ_LIFETIME_DAYS` (the request has expired, R-21).

For output `j` with value `v`:

```
rho_j  = H_rho(nf_1 || j)
rcm    = PRF_rcm-req(k, LE32(asset) || nf_1 || j)
cm_j   = H_cm(LE32(asset) || LE64(v) || auth_d || nkc_d || rho_j || rcm)
n_j, itag_j, iamt_j  as in §7.6
```

No package is needed. A memo needs a static address.

Wallet rule (SPEC-62): the amount field is a one-time pad keyed by `(k, asset, nf_1, j)`. A
wallet that builds another transfer with the same `nf_1` as one it has broadcast or shown to
anyone (a fee bump, a retry, a replacement) MUST give each output `j` that pays a request the
same amount as in the earlier transfer, or not pay that request at that `j`. Two such
transfers, on chain (one applied, one skipped in a bundle) or in the mempool, otherwise
publish `v XOR v'` to everyone (`request.json`, field `conflicting_payment`).

### 9.3 Receiving and restore

For a transfer and an output `j` whose `itag_j` equals `trunc_6(PRF_tag(k, LE32(asset) || n_j))`
(SPEC-176, SPEC-184): `v = LE64^-1(iamt_j XOR pad)`, then `rho_j`, `rcm` and `cm` as above; the payment
is recognised if `cm = cm_j`, and credited as an applied output (§7.8) at the stated depth.

**Scanning (SPEC-176, SPEC-184).** The tag can no longer be looked up by value: a live wallet
reads every entry of the slim slices (§17.1), `itag_j || n_j`, and computes one `PRF_tag` call per
entry and per request whose payable window the slice can hold; for each match it fetches the full
slot (`nf_1`, `j`, `iamt_j`) by a slot query (§17.8 item 3) and only then computes the amount and
`cm`. A restore reads the full slots (§17.8 item 4) and scans them the same way, computing `n_j`
from each slot's `nf_1` and `j`. A request of day `D` is
scanned in the slices `D − 1` to `D + 7`. The work per slice is `S × R` keyed SHAKE256 calls of 48
bytes (one Keccak-f each; 69 at 0.4.4), `S` the outputs of the slice and `R` the requests scanned in it; a
match (one false match in `2^48` slot-request pairs) costs one commitment check. A live wallet
has `R` equal to its open requests; a restore without high-water marks scans up to
`9 × (REQ_SCAN_PER_DAY + REQ_GAP)` = 2,484 requests per slice, and with marks the requests up to
them.

A wallet restored from seed, for each day `D`, derives the requests `(D, c)` for `c` from 0 up
to its recorded high-water mark for `D`, or without one up to `REQ_SCAN_PER_DAY` and then until
`REQ_GAP` consecutive counters are unmatched, and scans for them every applied transfer
anchored at or after height `(D − 1) × DAY_BLOCKS`. It needs the seed and the chain only.

Wallet rule (SPEC-62): a live wallet credits a payment to request `(D, c)` under the same
condition, so a restore finds exactly what the live wallet credited. The sender's refusal
window (§9.2) binds honest payers; a payment made outside it by a payer that ignored the rule
is still credited, live and on restore. A tag collision costs one commitment check (and, since 0.4.5, one
slot query of a live wallet) and never credits a wrong note. A holder of `k` (a payer, or anyone
the request was shown to) can post outputs whose tag matches with a wrong `cm`: each costs the
victim a slot query and is never credited (`cm` is recomputed and proved against a committed
root, R-7); §17.8 item 3 bounds the delay it causes (SPEC-186; `host_index.json` kind
`slot-flood`).

## 10. Note package

### 10.1 Plaintext and associated data

```
plaintext = LE64(v) || rho || rseed || memo          88 bytes, or 600 with a 512-byte memo (rho 48 bytes)
ad        = cm_j || j || LE32(BRANCH_ID) || network  54 bytes (cm_j 48 bytes)
```

### 10.2 Encryption

```
coins     = PRF_kem(rsk, ad || Hvar_pkg-plain(plaintext))
(K, c)    = ML-KEM-1024.Encaps_internal(ek_d, coins)     FIPS 203, algorithm 17
key       = H_pkg-key(K)
body      = ChaCha20-Poly1305(key, nonce = 12 zero bytes, ad, plaintext)     RFC 8439
package   = c || body                                   1,568 + 88 + 16 = 1,672 bytes,
                                                        or 2,184 with a memo
```

- The sender MUST run the FIPS 203 §7.2 encapsulation-key check first: `ek_d` is 1,568 bytes and
  each of the 1,024 twelve-bit coefficients in its first 1,536 bytes is below 3,329 (ML-KEM-1024,
  SPEC-137; to be verified against FIPS 203).
- ML-KEM-1024 is NIST category 5 (the level FIPS 203 assigns it; to be verified against FIPS 203).
  A package is the record-now-break-later target: whoever breaks its KEM later reads every
  recorded note's amount, memo and sender link, so it is at the profile's privacy level (§18).
  That a package does not reveal its recipient beyond `pkg_bucket` is a required property
  (anonymity under chosen-ciphertext attack, ANO-CCA; SPEC-182). What the literature establishes
  for it, and what it does not, is §18.6 (B): [MX23] proves it for round-3 Kyber, not for
  FIPS 203 ML-KEM-1024 as this section uses it.
- The coins are a function of the sender's `rsk`, the associated data and the plaintext, so a
  package can be re-created exactly; a different plaintext or position gives different coins,
  hence a different `K` and key, so the zero nonce is never reused under one key with another
  message.
- In a dispute the sender discloses the note and `coins`; the arbiter re-runs this section
  and compares packages.

### 10.3 Decryption

The recipient decapsulates with `dk_d`, derives `key`, opens `body` with `ad` built from the
on-chain `cm_j` and position, and accepts only if the plaintext has length 88 or 600,
`rho = H_rho(nf_1 || j)`, and the commitment recomputed with `rcm = H_rcm(rseed)` and its own
`auth_d`, `nkc_d` equals `cm_j`. It credits the note as an applied output (§7.8), once (SPEC-136).

### 10.4 Behaviour on failure

A recipient MUST NOT react observably to a package that fails at any step of §10.3: no
acknowledgement, no change in what it fetches or when.

### 10.5 Payment disclosure

`(asset, v, rho, rcm, auth_d, nkc_d, H_ek(ek_d))` lets a third party recompute `cm` and find
it among applied outputs. It does not reveal the nullifier or `ek_d`.

## 11. The wallet statement

Both proof systems prove this statement. It is written as a list of constraints over named
public inputs and witness values; the two circuits are written against this list and nothing
else. Statement version 0 handles the single asset `ASSET_YEC`.

There is one circuit per value of `auth_mode`: the mode-0 circuit (Falcon) and the mode-1
circuit (recovery key). P8 is not decided inside either: the verifier sets it from consensus and
picks the circuit by it (§11.1.1). Each circuit has its own witness (§11.2) and evaluates the
constraints of §11.3 that apply in its mode.

### 11.1 Public inputs

| # | Name | Type | Supplied by the verifier as |
|---|---|---|---|
| P1 | `anchor_root` | 48 bytes | note-tree root at the anchor height |
| P2 | `nf_1`, `nf_2` | 32 bytes each | from the transfer |
| P3 | `cm_1`, `cm_2` | 48 bytes each | from the transfer |
| P4 | `fee` | integer in [0, 2^64) | the fee of §7.1: `BASE_FEE × 2^fee_class`, plus `LEAF_PROOF_FEE` if flag `LEAFFEE` is set |
| P5 | `vb_in` | integer in [0, 2^64) | `−value_balance` if it is negative, else 0 |
| P6 | `vb_out` | integer in [0, 2^64) | `value_balance` if it is positive, else 0 |
| P7 | `m` | 64 bytes | the signed digest of §7.4 (of the 48-byte transfer hash, which covers the anchor block hash, §7.3) |
| P8 | `auth_mode` (the mode byte) | 0 or 1 at launch | consensus value at the block height: 0 = Falcon, 1 = recovery key; selects the circuit (§11.1.1). Once scheme `0x02` is enabled it is `auth_mode[scheme] + 2(scheme − 1)`, 0 to 3, with one consensus mode per scheme (§19 item 4, SPEC-150) |
| P9 | `reg_root` | 48 bytes | exit-registry root at the anchor height |

Since 0.4 P1, P3 and P9 are 48 bytes (SPEC-133). P7's length is unchanged and no circuit reads
the transfer hash, so the anchor block hash of SPEC-135 changes P7's value, never a constraint.

The verifier, not the statement, binds P1 to P9 to the transfer bytes: it computes them from
the on-chain transfer and the context (§7.2). The proof systems MUST absorb the verification
key, the circuit identifier and all nine public inputs into the Fiat–Shamir transcript before
any challenge. Appendix A records how each system does this, byte for byte, and the rules
A-1 to A-6 it is held to.

#### 11.1.1 Public-input prechecks (SPEC-67)

Before it verifies a leaf proof, its verifier MUST make these checks on the public inputs alone,
and refuse the proof if one fails:

| Check | Condition | Label |
|---|---|---|
| PC-1 (mode) | P8 equals `auth_mode[scheme] + 2(scheme − 1)`, where `scheme` is the transfer's (1, or 2 when flag `SCHEME2` is set) and `auth_mode[scheme]` is the consensus mode **of that scheme** at the height of the block that carries the transfer, and the proof is verified against the circuit of that scheme and mode. While only scheme `0x01` is enabled there is one consensus mode and P8 ∈ {0, 1}; a scheme that is not enabled has no consensus mode and every P8 of it is refused (SPEC-150) | `P8` |
| PC-2 (C0) | `nf_1 ≠ nf_2` | `C0` |

Neither is decided by a leaf circuit. A leaf circuit has one mode, so it cannot see PC-1; it MAY
also enforce C0, but no verifier may rely on it doing so. PC-1 and PC-2 bind **every verifier
of a leaf proof**: the node (§7.9 rules 3 and 6), and a bundle (recursion) circuit that
verifies leaf proofs inside its own proof (§15.3, rule BC-1). A bundle circuit MUST enforce PC-1 and
PC-2 as constraints on the public inputs of each leaf proof it verifies, MUST take the
consensus mode from its own public inputs (supplied by its verifier from consensus) and never
from a leaf proof, and MUST verify each leaf proof against the verification key of that mode.
A wrapper that leaves PC-2 to the leaf circuit accepts one note opened at both spends, which
doubles its value (SPEC-38); one that takes P8 from the leaf proof accepts a mode-1 proof,
which carries no signature, while mode 0 is in force, or a Falcon-only proof after mode 1 has
disabled mode 0 (R-29).

`prechecks.json` (§14) holds the vectors: each entry names a statement vector of
`statement.json`, repeats its public inputs, and gives the transfer's scheme, the consensus mode
of each scheme (`consensus_auth_modes`, `null` for a scheme not enabled), whether C1 to C11
hold for the vector's witness, and the expected verdict (`accept`, `P8` or `C0`). Eight entries
(SPEC-150) assume a release that enables scheme `0x02`: a scheme-`0x01` proof presented with
flag `SCHEME2`, and a scheme-`0x02` mode byte presented without it, are refused (`P8`), so a proof
of one scheme is never accepted as one of the other; after the migration deadline `D2` (scheme
`0x01` at mode 1, scheme `0x02` at mode 0) the scheme-`0x01` mode-1 proof is accepted and its
mode-0 proof refused. A verifier
and every bundle circuit MUST refuse every entry whose verdict is not `accept`, including the
four whose leaf constraints hold (`same-note-spent-twice`, `same-note-spent-twice-recovery`,
`mode-0-proof-where-consensus-is-mode-1`, `mode-1-proof-where-consensus-is-mode-0`).

#### 11.1.2 How the Falcon signature is bound to the transfer (SPEC-70)

The circuit never sees the transfer, its context or its transfer hash. The node recomputes
`transfer_hash` from the on-chain bytes of the transfer and its context (§7.3; §7.9 rule 5),
derives from it the 64-byte digest `m = SHAKE256("YugenFalconSigV1" || 0x0f ||
"YugenTransferV1" || transfer_hash)[0..64]` (§7.4: `yugen_falcon::message_digest` with the
context `YugenTransferV1`), and supplies `m` as public input P7. In mode 0, C9 checks the
witness signature `(r, s2)` against `h` and P7: F2 hashes `r || m` with `m` = P7. The witness
signature is therefore a signature on this transfer exactly because P7 is computed from the
transfer, and only the verifier computes it. No constraint takes the transfer hash or the
context string as an input, and a circuit MUST NOT derive `m` from a witness value; a
verifier, a bundle circuit included, MUST compute P7 from the transfer bytes itself and never
accept it from a prover. In mode 1, P7 is supplied the same way and no constraint reads it
(§11.5).

### 11.2 Witness

Each circuit has its own witness (SPEC-64). The tables list every witness value, the modes in which
it exists, and when it is used. A value that does not exist in a mode is not part of that
circuit's witness: no constraint of that circuit reads or bounds it. (The vector files carry
every field in every vector; a field that is not witness in the vector's mode is ignored, §14.)

Shared:

| Name | Type | Exists in |
|---|---|---|
| `h[0..512]` | Falcon public key coefficients, integers | modes 0 and 1 |
| `r` | signature nonce, 40 bytes | mode 0 |
| `s2[0..512]` | signature coefficients, signed integers | mode 0 |

`h` is one key for both spends in both modes. C8 bounds it always; C4 reads it (through `sig_i`)
when a spend is real; C9 reads it in mode 0 only. In mode 1 nothing signs, yet both real spends
open under the same `h`, since each note's `auth_d` commits to it; with two dummy spends `h` is
bound by C8 alone (SPEC-114).

For each spend `i ∈ {1, 2}`:

| Name | Type | Exists in | Used when |
|---|---|---|---|
| `dummy_i` | bit | modes 0 and 1 | always |
| `dx_i` | 32 bytes | modes 0 and 1 | `dummy_i = 1` |
| `v_i` | integer | modes 0 and 1 | always |
| `nk_i` | 32 bytes (`nk_d` of the note's address) | modes 0 and 1 | `dummy_i = 0` |
| `rho_i` | 48 bytes | modes 0 and 1 | `dummy_i = 0` |
| `rcm_i` | 32 bytes | modes 0 and 1 | `dummy_i = 0` |
| `pos_i` | integer | modes 0 and 1 | `dummy_i = 0` |
| `path_i` | T1: `path_i[1..20][0..3]`, 60 values of 48 bytes; T1b: `path_i[1..40]`, 40 values of 48 bytes | modes 0 and 1 | `dummy_i = 0` |
| `salt_i`, `rkh_i` | 32 bytes each | modes 0 and 1 | `dummy_i = 0` |
| `rk_i` | 32 bytes | mode 1 | `dummy_i = 0` |
| `lo_i`, `hi_i` | 32 bytes each | mode 1 | `dummy_i = 0` |
| `rpos_i` | integer | mode 1 | `dummy_i = 0` |
| `rpath_i[1..40]` | 40 values of 48 bytes | mode 1 | `dummy_i = 0` |

For each output `j ∈ {1, 2}`, in modes 0 and 1: `w_j` (integer value), `oauth_j` and `orcm_j`
(32 bytes each), `onkc_j` (48 bytes).

So the **mode-0 witness** is `h`, `r`, `s2`; per spend `dummy_i`, `dx_i`, `v_i`, `nk_i`,
`rho_i`, `rcm_i`, `pos_i`, `path_i`, `salt_i`, `rkh_i`; per output `w_j`, `oauth_j`, `onkc_j`,
`orcm_j`. The **mode-1 witness** is the same without `r` and `s2`, and with `rk_i`, `lo_i`,
`hi_i`, `rpos_i`, `rpath_i` per spend. Every registry-related value (`rk_i`, `lo_i`, `hi_i`,
`rpos_i`, `rpath_i`) exists in mode 1 only.

A witness value that exists in the circuit's mode but is outside its "used when" condition (the
opening values of a dummy spend; in mode 1 also a dummy spend's registry values) is constrained
by C1 and C2 only.

### 11.3 Constraints

Hash functions are those of §3 with the layouts of §5, §6 and §13.1.4. Integers placed in hash
inputs use the encodings of those sections. `enc(h)` is the 897-byte public-key encoding of
§11.4.

**All 48 bytes (SPEC-146).** Every equality of a constraint between 48-byte values covers all 48
bytes: C4's `nkc_i` and `rho_i` inside `cmin_i` and `rho_i` inside the nullifier, C5's root
against P1, C6's `cm_j` against P3 (with `onkc_j` and `H_rho(nf_1 || j)` inside it), and C11's
registry root against P9, and every 48-byte child a path step hashes. A circuit that packs a
48-byte value into field elements, cells or words binds every one of its 48 bytes (system B: six
64-bit words; system A: three 16-byte cells, or its transport of P1, P3 and P9 through `E_A`,
A.1), and a bundle circuit's copy of `pi` binds them likewise (BC-1). The vectors that alter byte
32 or byte 47 (§3.1) hold a circuit to this.

**C0 (distinct nullifiers).** `nf_1 ≠ nf_2`. This is a check on public input P2 alone: it is
precheck PC-2 of §11.1.1, which every verifier of a leaf proof MUST make before verifying the
proof, a bundle circuit included; a leaf circuit MAY also enforce it. Without it
one note opened at both spends satisfies C1 to C11 with `v_1 = v_2`, and C7 then credits the
outputs with twice the note's value (SPEC-38). A real and a dummy nullifier can never be equal:
they are outputs of different registry identifiers (§5.3).

**C1 (selectors).** `dummy_1 ∈ {0, 1}`; `dummy_2 ∈ {0, 1}`; and `auth_mode ∈ {0, 1}` (for a
scheme-`0x02` circuit, `auth_mode − 2 ∈ {0, 1}`, §19). The last is a condition on P8 alone and is
part of precheck PC-1 (§11.1.1): the verifier makes it and picks the circuit by P8, so a leaf
circuit, which has one mode, does not evaluate it. Any selector a circuit adds (the position
selectors of §6) is constrained as §6 says.

**C2 (ranges).** `0 ≤ v_1, v_2, w_1, w_2 < 2^64`; `0 ≤ pos_1, pos_2 < 2^40`; and in mode 1
only, `0 ≤ rpos_1, rpos_2 < 2^40` (`rpos_i` does not exist in mode 0, §11.2). Each bound holds
for both spends, real or dummy.

For each spend `i`:

**C3.i (dummy spend).** If `dummy_i = 1`: `v_i = 0` and `nf_i = H_nf-dummy(dx_i)`.

**C4.i (real spend: opening and nullifier).** If `dummy_i = 0`, with

```
nkc_i   = H_nkc(nk_i)
sig_i   = H_sig(0x01 || enc(h) || salt_i)
auth_i  = H_auth(rkh_i || sig_i)
cmin_i  = H_cm(LE32(ASSET_YEC) || LE64(v_i) || auth_i || nkc_i || rho_i || rcm_i)
```

then `nf_i = PRF_nf(nk_i, rho_i || cmin_i)`.

**C5.i (real spend: membership).** If `dummy_i = 0`: `Root(H_leaf(cmin_i), pos_i, path_i) =
anchor_root`, with `Root` of the tree shape in force (§6: T1 or T1b). This holds for every real
spend, whatever its value.

For each output `j`:

**C6.j (output).** `cm_j = H_cm(LE32(ASSET_YEC) || LE64(w_j) || oauth_j || onkc_j ||
H_rho(nf_1 || j) || orcm_j)`.

**C7 (balance).** `v_1 + v_2 + vb_in = w_1 + w_2 + fee + vb_out` as an equation over the
integers. Each term is below 2^64 and each side is below 2^66; a circuit MUST evaluate it in
arithmetic that cannot wrap its field at that size.

**C8 (public key range).** `0 ≤ h[t] ≤ 12288` for all 512 `t`. This holds in both modes; it
makes `enc(h)` the unique encoding of the key.

**C9 (Falcon signature).** If `auth_mode = 0`: constraints F2 to F5 of §11.4 hold for
`(h, m, r, s2)`. This holds whether or not a spend is real.

**C10.i (recovery key).** If `auth_mode = 1` and `dummy_i = 0`: `rkh_i = H_rk(rk_i)`.
A circuit MAY drop `rkh_i` from its witness and use `H_rk(rk_i)` in its place in C4's `auth_i`:
for a real spend the two forms accept the same witnesses, and for a dummy spend `rkh_i` is read by
nothing (SPEC-119). A circuit that does so refuses `auth-mode-1-without-recovery-keys` at C4,
not at C10 (§14: labels are the reference's).

**C11.i (not registered for exit).** If `auth_mode = 1` and `dummy_i = 0`, with
`t_i = H_exit-tag(nkc_i || rk_i)`: `lo_i < t_i < hi_i` as 256-bit big-endian integers, and
`RegRoot(H_reg-leaf(lo_i || hi_i), rpos_i, rpath_i) = reg_root`, with `RegRoot` as in §13.1.4.

*Byte order (SPEC-112).* `lo_i`, `t_i` and `hi_i` are the 32-byte strings as they stand (tags stay
32 bytes in 0.4; the range leaf over them and the registry's nodes are 48 bytes): `t_i` as
`H_exit-tag` outputs it, `lo_i` and `hi_i` as `H_reg-leaf` absorbs them. Byte 0 is the most
significant byte: a 32-byte string `x` stands for `Σ_{j=0..31} x[j] · 256^(31−j)`. So `a < b`
exactly when, at the first byte `j` where `a[j] ≠ b[j]`, `a[j] < b[j]` (the lexicographic order of
the byte strings). Neither string is reversed, word-swapped or reduced into a field before the
comparison. The registry's order in §13.1.4 is the same order. Vectors `recovery-registry-*`
(§14) separate it from the little-endian reading.

*What C11 does not need (SPEC-115).* No constraint excludes the tags `0x00…00` and `0xff…ff` or
requires `lo_i < hi_i` on its own: both comparisons are strict, so `lo_i < t_i < hi_i` already
gives `lo_i < hi_i` and `0x00…00 < t_i < 0xff…ff`.

Nothing else is constrained. In particular the statement does not constrain how `rcm` values
were derived, nor tags, records, fillers or packages.

### 11.4 Falcon-512 inside the statement

Constants: `n = 512`, `q = 12289`, ring `Z_q[x]/(x^512 + 1)`, bound `34,034,726`,
`K = HTP_SAMPLES = 680`. These are the checks of `yugen-falcon/docs/circuit-notes.md`.

**Encoding `enc(h)`.** 897 bytes: `0x09`, then the 512 coefficients in order, each as 14 bits,
concatenated most significant bit first (four coefficients fill 7 bytes).

**F1.** `0 ≤ h[t] ≤ 12288` (this is C8).

**F2 (hash-to-point).** Let `z = SHAKE256(r || m)[0..1360]` (the 104-byte input is one block;
the output is ten blocks). For `u = 0..679` let `t_u = 256·z[2u] + z[2u+1]` (big-endian) and
`acc_u = 1` if `t_u < 61445`, else 0. The number of accepted draws MUST be at least 512, and
`c[e]`, for `e = 0..511`, is `t_u mod 12289` for the `e`-th accepted draw in order. Draws after
the 512th accepted one are ignored. A signature whose nonce yields fewer than 512 accepted
draws in 680 does not satisfy the statement; the probability is below 2^-178 per signature.

**F3.** `−2047 ≤ s2[t] ≤ 2047` for all `t`.

**F4.** There are integers `s1[t]`, `−6144 ≤ s1[t] ≤ 6144`, and `k[t]`, `|k[t]| < 2^20`, with

```
c[t] − Σ_{a+b=t} s2[a]·h[b] + Σ_{a+b=t+512} s2[a]·h[b] − s1[t] = 12289 · k[t]     t = 0..511
```

over the integers (every term is below 2^34 in absolute value).

**F5.** `Σ s1[t]^2 + Σ s2[t]^2 ≤ 34,034,726` over the integers.

Notes that bind implementations:

- `s2` enters as coefficients, not as the 625-byte compressed encoding. The statement
  therefore also accepts an `s2` within the norm bound whose compressed form would not fit 666
  bytes. Unforgeability rests on the norm bound, the signer of §4.4 emits only signatures that
  fit, and so the difference gives a forger nothing.
- There is no constraint on the nonce. Falcon signatures are not strongly unforgeable: a
  second valid signature on the same digest does not contradict the scheme. Nothing in the
  statement, the transfer hash or any identifier depends on a signature being unique: the
  signature is witness only, the transfer hash excludes proofs, and replay is prevented by
  nullifiers.
- One signature authorizes the transfer. Both real spends open to the same `h`, so both notes
  belong to the wallet that signs.
- **F2's canonical `c` is immaterial, and the bound on `k` is implied (SPEC-68).** F4 depends on
  `c[t]` only modulo q: adding a multiple of q to `c[t]` changes `k[t]` and nothing else, and
  `s1[t]`, hence F5, is unchanged. So a circuit MAY use in F4 any representative
  `c'[t] ≡ c[t] (mod q)` with `0 ≤ c'[t] < 61445`, the draw `t_u` itself included, in place of
  `t_u mod 12289`. The bound `|k[t]| < 2^20` is implied by the other bounds: with
  `0 ≤ c'[t] ≤ 61444`, `|s2| ≤ 2047` (F3), `0 ≤ h ≤ 12288` (F1) and `|s1| ≤ 6144`,
  `|c'[t] − Σ ±s2·h − s1| ≤ 61444 + 512·2047·12288 + 6144 = 12,878,678,020`, so
  `|k[t]| ≤ 1,047,984 < 2^20`. A circuit that evaluates F4 over the integers (in bits, with
  no field to wrap) needs no separate check on `k`. A circuit that evaluates F4 in a field MUST
  still bound `k`, to `|k| < 2^20` or to any bound under which both sides of the equation stay
  below half the field's characteristic: there the bound is what makes the field equation the
  integer equation, because without it `k = (c − s2·h − s1)/q` exists in the field for every
  `s1`.
- **F4 cannot fail on its own.** For every `c`, `s2` and `h` exactly one `s1[t]` in
  `[−6144, 6144]` satisfies the congruence (12289 = 2·6144 + 1), and then `k[t]` is within the
  bound above; a wrong signature fails F5. The reference has no `C9.F4` label.
- **Table contents are tested separately (SPEC-69).** A circuit that implements F1 to F5 with
  lookup tables (exponent, logarithm, twiddle, reduction, square or byte-pattern tables of the
  mod-12289 arithmetic and the key packing) MUST test every entry of each table, exhaustively
  over its index range, against a second definition written independently of the table's
  generator (for example, each entry recomputed from its defining formula in another language
  or library). Fixed vectors cannot replace this: one instance reads 512 values of each
  quantity, so a wrong entry for a value no vector reaches passes every vector.
  `falcon_coverage.json` (§14) is the complement: 16 valid signatures by `yugen-falcon`,
  chosen so that across the set `h` and `c` take the values 0, 1, 2, 6143 to 6146, 12287 and
  12288; the draws `t_u` take 0, the first value of each residue band (12289, 24578, 36867,
  49156), 61444 (largest accepted), 61445 (smallest rejected) and 65535; `s1` and `s2` take
  −1, 0 and 1; and some `k[t]` is 0. The set reaches 6,026 distinct `h` values and 5,959
  distinct `c` values of 12,289, `s2` in [−555, 935], `s1` in [−636, 832], `k` in
  [−9,832, 8,991], a norm of 32,374,390 (bound 34,034,726), a 512th accepted draw at index
  564 and 53 rejected draws in one signature. Valid signatures do not reach `|s2|` near 2047
  or `|s1|` near 6144 (the norm bound admits them, the signer's distribution does not
  produce them): the statement vectors `sig-s2-2047`, `sig-s2-minus-2047` (F5 failures) and
  `sig-s2-minus-2048` (F3) cover the F3 boundary instead. F2's failure branch has no vector.

### 11.5 What the modes mean

- `auth_mode = 0` (launch): a transfer needs a Falcon signature on `m` under the key bound to
  each real spend's `auth_d`. A transfer with two dummy spends is signed by any key; it can
  only be a deposit, whose value is authorized by the transparent inputs.
- `auth_mode = 1` (disabled at launch): a real spend needs the address's recovery key in
  place of the signature, and proves that the address has no pending or completed exit (C11).
  A release enables it at a height and disables mode 0 at the same height (R-29); from that
  height every transfer is in mode 1, so the mode shows nothing about the wallet. In mode 1
  the statement does not read P7 (it is still supplied, §11.1.2); the transfer is bound to the
  proof by the transcript rule of §11.1 alone, so the device that holds the recovery keys produces the whole proof.
  That device needs, besides `rk_d` of each spent note's address: the account's Falcon public
  key `h` (897 bytes encoded; public-key material only, no signing key), each note's opening
  (`v`, `nk_d`, `rho`, `rcm`, `salt`, `rkh_d`) and note-tree path at the anchor, and, for each
  real spend, the range leaf `(lo, hi)` around its exit tag with its position and path in the
  exit registry at the anchor (§13.1.4), and the public inputs P1 to P9 (SPEC-113). `h` enters
  only through `sig_i = H_sig(0x01 || enc(h) || salt_i)` in C4 and the range check C8.

### 11.6 Evaluation order of the reference

`check_statement` evaluates C0, C1, C2 (the `rpos` bounds in mode 1 only), then for spend 1 and
spend 2 in turn C3 or C4 and C5, then
C6.1, C6.2, C7, C8, then either C9 (mode 0) or, for spend 1 and then spend 2, C10.i and C11.i
(mode 1), and reports the first violated
constraint by label (`C9.F2`, `C9.F3`, `C9.F5` for the Falcon parts). C4 has no separate
"commitment" failure: `nkc_i`, `auth_i` and `cmin_i` are defined by the witness, so any wrong
opening value surfaces as C4 (nullifier) or C5 (membership). The negative vectors record these
labels. A circuit is not required to report labels, only to reject, and MAY evaluate the
constraints in any order: a negative vector carries one fault, but where a fault violates
several constraints (`auth-mode-1-without-recovery-keys` violates C10.1 and C11.1) the
recorded label is the first in the order above (SPEC-118). The prechecks of §11.1.1
are evaluated by `precheck` (PC-1, then PC-2) and recorded in `prechecks.json`.

## 12. Addresses

### 12.1 Full address

The record a sender needs to pay static address `n` (`d = (static, n)`):

| Field | Bytes | Content |
|---|---|---|
| version | 1 | `0x00` |
| network | 1 | network byte |
| flags | 1 | bit 0: `ONCHAIN`, the address requires on-chain packages; bit 1: `SCHEME2`, the address's notes are authorised under scheme `0x02` (§19), **refused until that scheme is enabled**; bits 2 to 7 MUST be zero |
| `ek_d` | 1,568 | ML-KEM-1024 encapsulation key (SPEC-137) |
| `auth_d` | 32 | |
| `nkc_d` | 48 | |
| hosts | 1 + Σ(1 + len) | count (0 to 3), then for each mailbox host a length byte (1 to 255) and its name |

A wallet MUST reject a full address with an unknown version, network or flag bit, a failing
encapsulation-key check (§10.2), more than 3 hosts, an empty host name, or trailing bytes. A full
address is `1,651 + hosts` bytes (1,251 + hosts in 0.3: +384 for the ML-KEM-1024 key, +16 for
`nkc_d`). The short address (§12.2) is still 32 bytes and its text form unchanged in length.

### 12.2 Short address

```
short = H_addr( version || network || flags || H_ek(ek_d) || auth_d || nkc_d || Hvar_hosts(hosts) )
```

where `hosts` is the hosts field exactly as encoded in the full address. The text form is
Bech32m of the 34 bytes `version || flags || short` with the address HRP of the network, so the
version, network and flags are in the visible prefix: a wallet that does not know a version or
flag bit MUST refuse the address. A wallet handed a full address re-hashes it and compares.

### 12.3 Records

```
locator    = H_loc(short)
record_key = H_key(short)
del_hash   = H_del(del_token_d)
record     = del_hash || ChaCha20-Poly1305(record_key, nonce = 12 zero bytes,
                                           ad = locator || del_hash, full address)
```

The record is stored at `locator`. It is deterministic, so anyone holding the full address and
`del_hash` can refresh it byte for byte.

- Host rule (R-27): the first record written under a locator stands. A later write under the
  same locator is accepted only if it is byte-identical, or if it comes with a 32-byte token
  whose `H_del` is the stored record's first 32 bytes.
- Client rule: a record is accepted only if it decrypts with `ad` built from its own first 32
  bytes, parses under §12.1, has the network and flags of the short address in hand, and
  hashes to that short address.

### 12.4 Mailbox bucket

```
bucket = the first BUCKET_BITS bits of H_bkt( ek_d || LE32(epoch) ),  epoch = floor(height / MAILBOX_EPOCH_BLOCKS)
```

The input is `ek_d` itself, not its hash, so a payment disclosure (§10.5) does not let its
holder compute the bucket.

## 13. Safety mechanisms

### 13.1 The hash-only exit

A holder leaves the pool with hashes alone, in two messages. The amounts, the outflow cap,
exit maturity and frozen-mode accounting around it are in §13.3; this section fixes the
messages and the checks.

#### 13.1.1 Commit

```
nf  = PRF_nf(nk_d, rho || cm)                         the note's nullifier
xc  = H_exit( nf || Hvar_payout(payout_script) || rk_d )
t   = H_exit-tag( nkc_d || rk_d )                     the address's exit tag (80-byte body, 32-byte tag)
commit message = 0x00 || xc || t                      65 bytes
```

`payout_script` is the transparent script to be paid, 1 to `EXIT_PAYOUT_MAX` bytes. Both
values are hashes over the secret `rk_d`, so a commit reveals nothing about the note or the
address; two commits of one address share `t`. A commit pays the relay rate for its bytes.

Node rules for a commit at position `(height, index in block)`. Positions are ordered height
first, then index in the block: "earlier" and "earliest" in §13.1 always mean this order
(SPEC-40).

- Pending commits are keyed by the pair `(xc, t)` (SPEC-55, model X-1). If a commit with the
  same `xc` and the same `t` is already pending, the message has no effect (the earlier
  position stands).
- Otherwise it is recorded as pending under `(xc, t)` with `expiry = height +
  EXIT_REVEAL_MAX`, and `t` is added to the exit registry (§13.1.4) for good (SPEC-63).
- The transaction carrying the commit burns `EXIT_COMMIT_FEE` per commit, beyond its own fee:
  that value is taken from the transaction's transparent value balance and paid to no output,
  the coinbase included. Burned rather than paid to the miner, so that a miner cannot fill the
  registry with its own commits at no cost. A commit that would make the registry hold more
  than `2^REG_DEPTH − 1` tags is invalid. A commit with the same
  `xc` and another tag is a separate entry. Only a commit whose `t` is the tag of the note's
  address can be revealed (X2), so a copy of an honest `xc` under another tag, mined first,
  is inert: it neither blocks the honest commit nor can be opened.

**Refresh.** The message `0x00 || xc` (33 bytes), in a block at height `g`, refreshes every
pending commit with that `xc` that has not been refreshed and satisfies `commit height < g ≤
expiry` and `g ≥ expiry − EXIT_REFRESH_LEAD`: it sets `expiry = g + EXIT_REVEAL_MAX`. The
message is valid only if it refreshes at least one commit. A refreshed commit keeps its
position. One refresh per commit. The refresh carries no authentication, so the lead window
is what limits a refresh by someone else: it can move the end of the owner's window earlier
by at most `EXIT_REFRESH_LEAD` blocks (SPEC-57, model X-3). Wallet rule: a wallet refreshes
its own commit as soon as the lead window opens.

**Expiry.** A pending commit is removed after its expiry height. Its tag stays in the
registry (SPEC-63). A holder whose commit expired commits again (a new commit of the same
`xc` is recorded, since none is pending under that key) and reveals after `EXIT_REVEAL_MIN`
blocks; the tag already being present changes nothing for the exit. Its only effect is that
C11 fails for the address for good: once any note of an address has been committed for exit,
the recovery-key branch (mode 1) can no longer spend that address's notes, which is the
protection the holder wants once `rk_d` may become public. Mode-0 spends are unaffected.
Wallet rule: in the recovery era a wallet commits for an address only when it intends to exit
all of that address's notes.

Wallet rule: before the first reveal for an address, the wallet commits every note of that
address it knows (R-3).

Wallet rules for broadcasting a reveal (SPEC-60). A reveal makes `nk_d`, `rk_d` and `sig_d`
public the moment it is broadcast, mined or not, while the tag becomes permanent in the
registry (§13.1.4) only when a reveal is accepted on chain.

1. A wallet broadcasts a reveal only when, on its best chain, the commit `(xc, t)` is
   pending, the next block satisfies X3, and X1, X2 and X4 to X7 hold against its view of the
   tip.
2. From the first broadcast of a reveal for an address until a reveal of that address is
   accepted more than `REORG_DEPTH_MAX` blocks deep, the wallet keeps at least one pending
   commit carrying the address's tag: before the last such commit expires it mines another
   one (a commit of any `xc` under the tag is enough; `t` can only be computed with `rk_d`).
   Since SPEC-63 the tag cannot leave the registry, so this rule is defence in depth: it
   keeps the exit itself available, and it would keep the guard if a node got permanence
   wrong.

#### 13.1.2 Reveal

| Field | Bytes | Content |
|---|---|---|
| version | 1 | `0x00` |
| asset | 4 | `LE32` |
| `v` | 8 | `LE64` |
| `sig_d` | 32 | §5.1 |
| `rk_d` | 32 | recovery key |
| `nk_d` | 32 | the address's nullifier key |
| `rho` | 48 | |
| `rcm` | 32 | |
| `pos` | 8 | `LE64` |
| `anchor_height` | 4 | `LE32` |
| `path` | 2,880 (T1) or 1,920 (T1b) | the path of §6 in the shape in force: T1 levels 1 to 20, three 48-byte siblings each; T1b levels 1 to 40, one each |
| payout length | 2 | `LE16`, 1 to `EXIT_PAYOUT_MAX` |
| `payout_script` | variable | |

The public key is not revealed. Revealing `nk_d` makes every note of the address linkable. Under T1
the fixed part is 3,083 bytes (2,107 in 0.3), then the payout script. An exit's anchor needs no
block hash: X5 checks the path against the stored root and no proof is made.

#### 13.1.3 Node rules for a reveal

In a block at height `g`, after removing expired commits:

- **X1.** The message decodes; `asset = ASSET_YEC`; `v ≥ 1`; `pos < 2^40`. In normal mode
  (not frozen), `v ≤ K`, the gross cap of the window that holds `g` (§13.3.5; SPEC-99): the
  released claim is a withdrawal (X8), and a withdrawal above `K` could never be served. `K`
  never falls while the pool is not frozen, so the release, which comes later, fits its own
  window's `K` too. In frozen mode there is no such limit (the claim is settled by §13.3.9).
  Wallet rule: a note above `K` is split by a transfer before it is exited in normal mode.
- **X2.** With `nkc = H_nkc(nk_d)`, `auth = H_auth(H_rk(rk_d) || sig_d)`,
  `cm = H_cm(LE32(asset) || LE64(v) || auth || nkc || rho || rcm)`, `nf = PRF_nf(nk_d, rho || cm)`,
  `xc = H_exit(nf || Hvar_payout(payout_script) || rk_d)` and `t = H_exit-tag(nkc || rk_d)`: a
  commit is pending under the key `(xc, t)` (SPEC-55). A pending commit with this `xc` and
  another tag does not satisfy X2. "The reveal's commit" below is this commit.
- **X3.** `commit height + EXIT_REVEAL_MIN ≤ g ≤ expiry`, in both eras (SPEC-58). Because
  `EXIT_REVEAL_MIN > REORG_DEPTH_MAX`, a reveal is never mined less than `REORG_DEPTH_MAX + 1`
  blocks after its commit, so a reorganisation that a node accepts cannot remove the commit
  from under a reveal and let a miner who has read the reveal re-order commits ahead of it
  (SPEC-39, model E-3). Because `EXIT_REVEAL_MIN ≥ ANCHOR_WINDOW + 16`, every anchor valid when
  a reveal is mined is later than the commit (§13.1.4).
- **X4.** `anchor_height` is a multiple of 16 and below `g`. There is no 96-block window for
  exits and no cut-off in frozen mode: the note tree does not grow once frozen mode is entered,
  so any anchor at or after the freeze proves membership in the final tree, and §13.3.9 places
  the claim in its bucket by the note's position, not by the anchor (SPEC-59).
- **X5.** `Root(H_leaf(cm), pos, path)` equals the note-tree root at `anchor_height`.
- **X6 (payout registry).** If `nkc` has a registered payout `(p, e)` and
  `p ≠ Hvar_payout(payout_script)`: the reveal is invalid unless its commit position is
  earlier than `e`.
- **X7 (nullifier).** If `nf` has no claim: `nf` MUST NOT be in the nullifier set. If `nf` has a
  held claim: the reveal's commit position MUST be earlier than the claim's. If `nf` has a
  released claim, the reveal is invalid. If `nf` has a voided claim, the reveal is accepted.

A valid reveal: removes its commit from the pending set and makes its tag permanent in the
exit registry; registers `nkc → (Hvar_payout(payout_script), commit position)` if `nkc` had no
entry, or replaces the entry in the X6 case and voids every held claim of that `nkc` that pays
another script, or otherwise (same payout) keeps the payout and sets the entry's position `e`
to the earlier of `e` and the reveal's commit position; adds `nf` to the nullifier set; and
opens a **held** claim `(commit position, nkc, v, payout_script)` for `nf`, voiding the held
claim it supersedes.

- **X8 (release).** At the end of each block, after removing expired commits, a held claim
  is **released** when no pending commit **with the claim's tag** has a position earlier than
  both the claim's commit position and the position `e` of its address's registry entry
  (SPEC-56, model X-2; SPEC-103, model X-4). In normal mode its payout is then a withdrawal
  of `v` under §13.3.5 at the releasing block (SPEC-100, model O-1): it debits `B`, counts to
  `G`, and its output (script `payout_script`, value `v`) is immediate, maturing or queued
  like any withdrawal's, and voided at a freeze like one. In frozen mode a released claim
  becomes a frozen-mode claim instead (§13.3.9). A voided claim pays nothing.

  Why only commits earlier than `e`. Commits under other tags never hold a claim, and any
  competing reveal of the note must carry the address's tag (X2). Before the address's first
  accepted reveal only a holder of `rk_d` can compute the tag, so every commit earlier than
  `e` (which is at most the first reveal's commit position) is the owner's. After that reveal
  `rk_d` and `nk_d` are public and anyone can commit under the tag; a commit made then is later
  than `e`, and by X6 its reveal can never change the payout, so letting it hold claims would
  protect nothing and would let anyone hold every later note of the address, in frozen mode
  past the late window (finding X-4). The hold therefore keeps every protection of the global
  one.

What these rules give:

- *Earliest commitment wins.* Whoever learns `rk_d`, `nk_d` and the opening from a reveal can
  only commit later than the honest holder. If a later commit's reveal is mined first, its
  payout is held while the earlier commit is pending, and the earlier commit's reveal voids it
  (R-20).
- *One payout per address.* After an address's first reveal, every exit of that address pays
  the same script. A former payer who knows another note of the address cannot exit it to
  itself (R-3).
- *No lock-out by third parties.* Someone without `rk_d` can neither occupy the owner's
  commit key (SPEC-55), nor hold the owner's claims (SPEC-56; after the first reveal, when the
  tag is public, by the registry limit of SPEC-103), nor shorten the owner's window by more
  than `EXIT_REFRESH_LEAD` (SPEC-57); it can delay an exit only by censorship.
- *Bounded storage.* A commit is pruned at most `2 × EXIT_REVEAL_MAX` blocks after it was made.

#### 13.1.4 Exit registry tree

The exit registry is the set `T` of the exit tags of every commit ever mined (SPEC-63): a tag
enters with its first commit and never leaves; expiry removes the pending commit only.
Its root is defined after every block; the root at an anchor height is P9.

Let `t_0 < t_1 < … < t_{s-1}` be the elements of `T` in increasing order as 256-bit big-endian
integers (byte 0 most significant: the lexicographic order of the 32-byte strings, as in C11,
SPEC-112), `t_{-1} = 0x00…00` and `t_s = 0xff…ff` (32 bytes each).

```
RL_i            = H_reg-leaf(t_{i-1} || t_i)        i = 0..s        (s + 1 range leaves, 48 bytes each)
RE_0            = H_reg-empty()                                                       48 bytes
rnode(l, a, b)  = Hnode_reg-node(l, a || b)
                = SHAKE256(59 67 00 74 || l || 0^11 || a || b)[0..48]   l = 1..40, one byte (§3.1)
RE_l            = rnode(l, RE_{l-1}, RE_{l-1})
```

A binary tree of depth 40: position `i` holds `RL_i` for `i ≤ s` and `RE_0` otherwise; a node
at level `l` over children `a` (left) and `b` (right) is `rnode(l, a, b)`; the root is at level
40. For a leaf at position `rpos` with siblings `rpath[1..40]`:

```
cur_0 = leaf
cur_l = rnode(l, cur_{l-1}, rpath[l])     if bit (l-1) of rpos is 0
      = rnode(l, rpath[l], cur_{l-1})     if it is 1
RegRoot(leaf, rpos, rpath) = cur_40
```

A tag `t` is not in `T` exactly when some range leaf `(lo, hi)` of the tree has `lo < t < hi`.
The values `0x00…00` and `0xff…ff` are not valid tags.

Why this closes R-3 for the recovery-key branch: an address's tag enters the registry at its
first commit, at least `EXIT_REVEAL_MIN ≥ ANCHOR_WINDOW + 16` blocks before any reveal of the
address can be mined (X3), and wallet rule 1 of §13.1.1 keeps it from being broadcast earlier.
Every anchor still valid when `rk_d` becomes public is later than the commit, and the commit
cannot be reorganised away (`EXIT_REVEAL_MIN > REORG_DEPTH_MAX`), so the anchor's registry root
contains the tag, and so does every later root, since a tag never leaves (SPEC-63); C11 then
fails for that address. A reveal broadcast but never mined, after its commit expired, exposes
nothing: the tag is still there.

**Sizing (SPEC-63).** Permanent tags accumulate, so the depth and `EXIT_COMMIT_FEE` must make
filling a meaningful share of the tree unaffordable. Figures use a block of at most 2,000,000
bytes every 75 seconds (Ycash's limits, quoted from memory) and count only the 65 message
bytes per commit, so they understate the cost: at most 30,769 commits per block.

| Depth | Capacity `2^d − 1` | Full blocks to fill | Time at 75 s | Burned at 0.001 YEC per commit |
|---|---|---|---|---|
| 32 | 4.29 × 10^9 | 139,600 | 121 days | 4.3 million YEC |
| 40 | 1.10 × 10^12 | 3.57 × 10^7 | 85 years | 1.1 billion YEC (52 × the 21 million supply) |

At depth 40, 1 % of the tree is 1.1 × 10^10 commits: 357,000 full blocks (310 days of every
block filled) and 11 million YEC burned, more than half the supply. Depth 32 can be filled in
four months for a fifth of the supply. Depth 40 costs 8 more `reg-node` hashes per spend, in
mode 1 only: a native evaluation skips a dummy spend's path, but a circuit has no data-dependent
control flow and computes all 40 levels for both spends, real or dummy (SPEC-117). If the fee in zatoshi loses its meaning, a release changes the parameter. Only a holder of `rk_d` can compute a tag, so nobody else can register an
address.

### 13.2 The canary

**Canary root.**

```
root* = H_yugen-canary()                                              48 bytes
```

`root*` is never the root of the note tree. A **canary-root claim** is a leaf transfer with
flag `CANARY` set. Its anchor slot resolves as usual (the anchor height sets its expiry and is
in the transfer hash), and its anchor root is `root*`. Node rules for a claim (R-2):

- `CANARY_CLAIM_MIN ≤ value_balance ≤ BOUNTY_AT_CLAIM` (so `vb_in = 0`, `vb_out ≥ V_c`).
- The prechecks of §11.1.1 pass and both proofs verify for the public inputs of §11.1 with
  `anchor_root = root*`.
- The transfer is not applied: its commitments are not appended and its nullifiers are not
  added.
- The claim's transparent outputs (at most `BOUNTY_AT_CLAIM`, enough for fees) are paid from
  the canary-root bounty output that the activation parameters create outside the pool
  (`CANARY_ROOT_BOUNTY`), never from the pool: the claim's `value_balance` is not accounted to
  the turnstile, and the pool balance is unchanged by a claim (SPEC-41, model C-1). The rest of
  the finder's bounty is paid at the frozen-mode settlement, net of `BOUNTY_NET_LAMBDA` times
  the over-claim (§13.3.4, SPEC-105).
- A valid claim puts the pool in frozen mode.

A transfer with two dummy spends cannot be a claim: dummies have value 0 (C3), so C7 cannot
balance a positive `vb_out` with `vb_in = 0`. A real spend needs a membership path to `root*`
(C5), which is a preimage of `H_yugen-canary` under the node hash: only a forged proof claims it.

A canary-root claim, and the claims of §13.2.1 and §13.2.2, are accepted while the pool is
paused and are invalid in frozen mode. None is valid inside a bundle (§15.1).

**Funded canary note.** Constants:

```
nk*   = H_canary-nk()          published nullifier key of the note's address
nkc*  = H_nkc(nk*)             48 bytes
auth* = H_canary-auth()        no known preimage under H_auth
rho*  = H_canary-rho()         48 bytes
rcm*  = H_canary-rcm()
cm*   = H_cm(LE32(ASSET_YEC) || LE64(CANARY_VALUE) || auth* || nkc* || rho* || rcm*)
nf*   = PRF_nf(nk*, rho* || cm*)
```

`cm*` is appended as leaf 0 in the activation block, before that block's transfers. Node rule:
`nf*` entering the nullifier set, by a transfer or by an exit reveal, puts the pool in frozen
mode. Spending the note needs an opening of `auth*` (C4), and exiting it needs one too (X2);
none is known. A dummy cannot emit `nf*` (§5.3).

#### 13.2.1 Single-system canaries (SPEC-85; review R-15)

```
root_A = H_canary-a()        root_B = H_canary-b()          48 bytes each
```

Neither is ever the root of the note tree. A **system A canary claim** is a leaf transfer with
flag `CANARY_A`; its anchor root (P1, and the root in its transfer hash) is `root_A`, and its
transaction carries the system A proof only. Node rules: `CANARY_CLAIM_MIN ≤ value_balance ≤
BOUNTY_AT_CLAIM`; no system A claim was accepted since system A's record was last cleared (since
activation if it never was; SPEC-163); the prechecks of §11.1.1 pass and the
system A leaf proof verifies for the public inputs of §11.1 with `anchor_root = root_A`. The
transfer is not applied and the turnstile is not touched; the claim's outputs are paid from the
canary reserve outside the pool (§13.3.4, SPEC-106), which always holds that amount for every
canary that has not fired. System B is the same with `CANARY_B` and `root_B`.

*What can satisfy it.* A real spend needs a membership path to `root_A` (C5), and two dummies
cannot balance a positive `vb_out` (C3, C7), exactly as for `root*`. So an accepted claim is a
false statement proven in system A: a failure of system A's proof system or of its leaf
circuit. System B is not asked, so the claim says nothing about B, and a forger who has broken
only A cannot have put a false transfer on chain, because every applied transfer is also
proven in B. The distinct roots keep the three claims apart: a proof made for `root_A` is not a
proof for `root*` or `root_B`.

*What it triggers: a pause and a release, not the freeze, unless the other system is shown
broken too.* An accepted claim records the system as broken, a state that only a release
(one that replaces the system) clears, and only at the activation height of a network upgrade
(SPEC-163, below). If the **other** system is recorded as broken at that
moment, the two accepted claims prove both leaf systems broken, which is exactly what a forger
needs to apply false transfers: the claim then puts the pool in **frozen mode** at that
transaction, as the canary root does (`Z` set as for a canary, bounty share
`BOUNTY_FREEZE_PERMILLE`; SPEC-102, model K-1). Without this rule a forger who broke both
systems would claim both bounties, sit out the pause, and forge with the pool open, never
firing the canary root. Otherwise the claim starts a **canary pause** at that transaction
(§13.3.7). A single claim does not freeze the pool: no forged value entered through the claim,
the other system still enforces the statement, and a permanent freeze would let the breaker of
one system end the pool that the second system exists to keep alive. It does not use the
bundle-only halt either: the break is in the leaf layer, so leaf transfers are no safer than
bundles. It pauses because the pool now rests on one system where its design requires two; the
pause gives `PAUSE_BLOCKS` blocks, renewable by the miners' signal, for the release that
replaces the system or freezes the pool. If no release comes, the pause ends and the pool runs
on (a pause never locks value for good, §13.3.10), with the break still recorded, so the other
system's claim would freeze it. The mixed pairs (a single-system claim with a recursion claim)
need no such rule: the bundle-only halt already stops the only forgery they enable (bundles),
and leaf transfers still rest on one sound leaf system.

*Which scheme a claim targets (SPEC-150).* A canary claim is a leaf transfer, so PC-1 applies to
it with its own scheme: once scheme `0x02` is enabled a claim MAY set flag `SCHEME2`, and is then
verified against scheme `0x02`'s circuit of that scheme's consensus mode. Between `H2` and `D2`
both schemes' circuits are live and each can be claimed against; from `D2` a scheme-`0x01` claim
is verified against scheme `0x01`'s mode-1 circuit, the one still live (§19 item 6). The roots,
the bounty and "accepted once per system" are per system, not per scheme: a false statement
proven in either scheme's circuit of system A is a failure of system A.

*Precomputed canary forgeries are a switch the forger holds (SPEC-147, review N1).* The canary
statements are precomputable on purpose (§7.3): their roots are constants and their transfer
hashes cover no block hash. So a forger who can forge a canary proof can do so offline and fire
the claim when it chooses: the canary root (or the funded note) as a **freeze switch**, a
single-system claim as a **pause switch**. That is the price of detection by a bounty, and the
rules bound it: each single-system claim is accepted once per system and starts one canary
pause of `PAUSE_BLOCKS`, extended only by the miners' signal (§13.3.7); only both systems'
claims, or the canary root, freeze; and in frozen mode the settlement pays every honest claim in
full while the pool is solvent (§13.3.9). One case reaches a system A claim at a lower cost than
a break of system A's proof system: system A binds a leaf's public inputs through the 32-byte
`E_A(pi)` (A.1), and a claim's `pi` is a constant up to the forger's own choices, so a collision
of `E_A` between the claim's `pi` and a true statement the forger can prove (any statement over a
tree of its own making: a leaf circuit does not check P1 against the chain) gives a valid system
A claim after about `2^128` evaluations, all offline. It is a break of system A's public-input
transport, not of system B (which absorbs the 48-byte values whole, A.2), so it fires the pause,
never the freeze, and the pause is the right response: a release then raises A's transport
(§18.2). The forger can hold it and fire it when it likes; that is a liveness trade, at `2^128`
work, recorded here beside the detection argument.

*When a held claim can fire, and what bounds the switch (SPEC-162, SPEC-163; the step 0.7
models' `pauseswitch` and finding R-1).* A canary claim's transfer hash covers `BRANCH_ID` and
`anchor_height` (§7.3), and its anchor height must be valid in its block (§8.1), so a held claim
fires only within `ANCHOR_WINDOW` blocks of the anchor height it was computed for, and only under
the `BRANCH_ID` it was computed for: "when it likes" is "within 96 blocks of a height it chose in
advance", and each further firing time it wants to hold costs another claim (for an `E_A`
collision, another `2^128` search).

**The release rule (SPEC-163, model finding R-1; normative).** 0.4.1 required that a release
which clears a record change the system's transport or the branch identifier; a node could not
check that, and a release that did neither let a claim held through it fire again. Since 0.4.2
the rule is a consensus rule:

1. **A system's canary record is cleared only at the activation height of a network upgrade, and
   every network upgrade has a `BRANCH_ID` that no earlier one used** (so a release that replaces
   a system is a network upgrade, as every Yugen release that changes consensus is). The clear
   takes effect at the start of the activation block, before its first transaction. Each
   consensus value that covers `BRANCH_ID` (the transfer hash, §7.3; a recursion claim's `m`,
   §13.2.2; `dep_sighash`, §15.5; the package's associated data, §10.1) is computed with the
   `BRANCH_ID` in effect at the height of the block that holds the transaction (§7.2).
2. **A claim computed before the upgrade is therefore invalid after it**: its transfer hash, and
   so its `m` (P7), was computed with the earlier identifier, and its proof does not verify for the
   statement the node evaluates at a height from the activation on. This holds for every claim
   held from before the upgrade, whatever its anchor height (a held claim may carry an anchor
   height at or after the activation height: an anchor-height floor would not refuse it, which is
   why the models rejected that form), and for every claim that fired before it: a fired claim is
   public, and anyone may submit it again while its anchor is valid, but before the clear it is
   refused as "accepted before" and after it by the identifier.
3. **What the clear does.** It sets the system's record to "not broken" and re-arms its canary: a
   claim against the replacing system, computed under the new identifier, is accepted once more
   under the rules above, and the canary reserve keeps its amount back again (§13.3.4, SPEC-164).
   It changes nothing else: a canary pause in progress runs to its `end` (miners may renew it), a
   freeze stays (§13.3.8), a bounty claim recorded for the fired canary is paid as §13.3.4 states
   (by the release that confirms the break, at its activation height), and claims accepted
   before the activation stay on the chain with every effect they had.
4. **Mempool.** At the activation height a node removes from its mempool every transaction whose
   consensus values were computed under the earlier identifier, canary claims included, as it
   re-checks every entry for the next block; if the activation block is disconnected it does the
   same for transactions computed under the new identifier. A wallet or claimant re-makes a claim
   or transfer under the new identifier, which for a canary claim against a replaced system means
   a break of the replacing one.
5. **Undo.** The clear and the re-arm (the record, the "accepted since" state and `unfired`) are
   state changes of the activation block, listed in its undo record (§13.3.2); disconnecting that
   block restores them, so a reorganisation across the activation height leaves each chain with
   its own rules.

The upgrade clears only the records the release names (those of the systems it replaces); an
upgrade that clears none still changes the identifier, so every held claim dies at every upgrade.
A claim computed under the new identifier before the activation (the identifier is published with
the release) is valid after it only if the system it targets still accepts it, i.e. only if the
upgrade did not replace that system: such a claim reports a break of the system that runs, and is
not stale. The same rule applies to the recursion canaries' records (§13.2.2).

The bound on the switch is therefore **per network upgrade, enforced**: in each stretch between two
upgrades that clear a record, a held single-system claim gives at most one canary pause of
`PAUSE_BLOCKS + 1` = 1,153 blocks for that system (no deposits, transfers, bundles, withdrawals or
queue service; maturity clocks stop; exit commits and reveals continue), extended only by the
miners' signal, and, if the other system's claim stands at that moment, the freeze, settled in full
while the pool is solvent (§13.3.9); a claim held from an earlier stretch can neither pause nor
freeze. Since 0.4.1 the pause leaves the miners' cool-down as it was (§13.3.7, SPEC-157), so the
holder of the switch cannot also choose a stretch in which the miners' signal is refused.
*Why (R-1):* without the rule, a claim held through a release that cleared the record fired after
it (trace, the models' units, `ANCHOR_WINDOW` 2, `PAUSE_BLOCKS` 1: system A claims held for
anchors 0 and 2; the first fires at block 1, the release clears A at 2, the second fires at 3: two
pauses for the work of one epoch), and with a genuine system B claim standing a stale A claim froze
the pool (A fires at 1, the release at 2, at block 2 a genuine B claim and a replay of the A claim:
FREEZE, on the strength of a break the release had retired). Under the rule the second claim and
the replay are refused (`safety.json` kind `canary-release-trace`, each trace under the rule, the
rule not followed, and the anchor-height floor; since 0.4.3 the floor's traces apply the floor
alone, with no new identifier, and show it insufficient: the held claims pause the pool or freeze it,
SPEC-174, model finding V-4; 0.4.2's reference changed the identifier under the floor too, so its
traces showed the floor as if it worked). Provenance: the finding, the enforcement by
`BRANCH_ID` and the rejection of the anchor-height floor are the models' (Original, the Ycash
developers, 2026; `yugen-models` `models/pauseswitch.py` `ReleaseRule`, `tla/ReleaseRule.tla`, the
rule checked clean at 1,732 and 2,849 states in both checkers; `docs/findings.md`, re-check at
0.4.1, question (c)); items 3 to 5, the mempool and undo statements and the re-arm, are this
specification's (Original, the Ycash developers, 2026; SPEC-163, SPEC-164; not model-checked).
That network upgrades carry new branch identifiers is Zcash's and Ycash's practice (from memory,
not re-read for this specification); this specification makes it a rule for Yugen's releases.

#### 13.2.2 The recursion canary (SPEC-86; review R-15)

A **recursion canary claim** is a transaction whose Yugen field is

```
system(1) || vout || proof_hash(32)          system = 0x01 (A) or 0x02 (B)
```

with `vout` a serialized transparent output vector. It claims that the bundle statement
`bstmt_R` below has a valid sub-bundle proof in that system. The **canary leaf** has the public
inputs (§11.1)

```
anchor_root = root_R = H_canary-r() (48) nf_1 = nf_2 = 32 zero bytes      cm_1 = cm_2 = 48 zero bytes
fee = vb_in = vb_out = 0                 auth_mode = the consensus mode   reg_root = 48 zero bytes
m = H_canary-claim( LE32(BRANCH_ID) || network || system || Hvar_tout(vout) ) || 32 zero bytes
```

and `bstmt_R` is the digest (§15.3) of a sub-bundle of that one leaf with every record unclaimed
(`count = 1`, three empty scripts, so `attr = H_node-recs` of 128 zero bytes since 0.5.1, SPEC-208;
since 0.3.2 its proof count is 2). The value of `bstmt_R` therefore differs from 0.5.0's. Node rules: the system byte is valid; no recursion
claim of that system was accepted since that system's recursion record was last cleared (at the
activation height of a network upgrade only, with a new `BRANCH_ID`, which `m` covers, exactly as
§13.2.1's release rule states for the single-system records; SPEC-163); the sum of `vout` is at least `CANARY_CLAIM_MIN` and
at most `BOUNTY_AT_CLAIM`; the proof has the committed hash, is at most `PROOF_BYTES_MAX` long,
and that system's bundle verifier accepts it for `bstmt_R` with the verification key of a
one-leaf sub-bundle in the consensus mode. The claim's outputs are paid from the canary reserve
(§13.3.4); the pool is not touched. For block weight a recursion claim counts with the bundle
transactions under W5, not under W4 (§16.2, SPEC-104, model W-2), so a claim whose proof is as
long as `PROOF_BYTES_MAX` can always be mined; the miner who includes it makes room by leaving
bundles out.

*What can satisfy it.* The canary leaf has `nf_1 = nf_2`, which precheck PC-2 refuses, and
rule BC-1 of §15.3 makes every sub-bundle circuit enforce PC-2 on each leaf's public inputs.
No leaf proof, valid or forged, helps: the constraint is the bundle circuit's own. So an
accepted claim is a false statement proven by a bundle proof: a failure of that system's
recursion layer (its bundle circuit, its in-circuit verifier) or of the proof system under it.
`m` binds the claimant's outputs, so a relay cannot redirect the bounty.

*What it triggers: the bundle-only halt.* An accepted claim turns the halt of §13.3.11 on at
that transaction. Leaf transfers keep running: each is verified by the node directly in both
systems and no recursion is involved. It does not freeze the pool, for the reason given in
§13.2.1, and it does not pause it, because the layer shown broken is taken out of use by the
halt itself. A failure of the proof system under the recursion layer also satisfies the
system's leaf canary (§13.2.1), which has its own trigger.

### 13.3 Consensus safety rules

These rules are consensus (node rules) unless marked otherwise. They come from the plan's §9,
its tables of changes accepted from the step 0.9 review and the step 0.7 models, and the model
results named in brackets; each is SPEC-42 to SPEC-50. The integer arithmetic is implemented in
`yugen-ref` (`safety.rs`) and fixed by `vectors/safety.json`. No rule uses floating point.

#### 13.3.1 Parameters

All are provisional (step 1.7, decisions SQ-11, SQ-19, SQ-20, SQ-21); amounts in zatoshi. The
safety parameters (`RATCHET_*`, `OUTFLOW_*`, `SMALL_WITHDRAWAL_MAX`, `EXIT_MATURITY`,
`CANARY_ROOT_BOUNTY`, `BOUNTY_*`, `CANARY_RESERVE_*`) are **provisional pending calibration
(plan step 1.7)**: at the values below they do not meet the incentive constraints R1 to R3 for
every cap the ratchet reaches (SPEC-130, below), and no release may activate Yugen with values
that do not.

| Name | Value | Meaning |
|---|---|---|
| `RATCHET_C0` | 2,100,000,000,000 (21,000 YEC) | value cap at activation |
| `RATCHET_P` | 103,680 | blocks per doubling of the value cap |
| `RATCHET_CMAX` | `64 × RATCHET_C0` | ceiling of the value cap; raised only by a release |
| `OUTFLOW_WINDOW` | 1,152 | blocks per outflow window |
| `OUTFLOW_CAP_PERMILLE` | 125 | the window's gross cap `K`, in permille of `cap` at the window's first height (§13.3.5) |
| `OUTFLOW_IMMEDIATE_PERMILLE` | 250 | the window's immediate budget `Ks`, in permille of `K` |
| `OUTFLOW_FEE_PERMILLE` | 250 | the window's fee budget `Kf`, in permille of `K`; the pool pays out at most `floor(Kf / OUTFLOW_WINDOW)` of fee income a block (§13.3.5, SPEC-148, SPEC-156, models O-4, O-5); provisional (0.4: 1000; SPEC-158), calibrated in step 1.7 under the fee constraint below |
| `OUTFLOW_FEE_EXCESS_PERMILLE` (`φ`) | 500 | since 0.4.2 (SPEC-167): a block's fee income above `kf` is paid up to `af = floor(floor(K × φ / 1000) / OUTFLOW_WINDOW)` more, within the room the gross cap has left (`K − G`), and that part is counted to `G` (§13.3.5); provisional, the lead architect's ruling on the models' option (v) |
| `SMALL_WITHDRAWAL_MAX` (`τ`) | 10,000,000,000 (100 YEC) | largest withdrawal that may be immediate |
| `EXIT_MATURITY` (`M`) | 1,152 | unpaused blocks before a maturing output is spendable |
| `MATURITY_DOUBLE_PERMILLE` | 50 | trigger outflow (§13.3.5: the `OUTFLOW_WINDOW` blocks before the output's block, less the fee excess), in permille of the pool, above which `M` doubles |
| `HALT_SIGNAL_WINDOW`, `HALT_SIGNAL_NEED` | 288, 231 | coinbases looked at, halt tags needed (80 %) |
| `PAUSE_BLOCKS`, `PAUSE_COOLDOWN` | 1,152, 1,152 | pause length, and the gap after a pause before a new one |
| `PROVER_PERMILLE` | 600 | since 0.5.0 (SPEC-202): a bundle's provers' pot `POT_b`, in permille of its applied fees (§13.3.3); replaces `HOST_SHARE_MAX_PERMILLE` (500), retired |
| `MINER_MIN_PERMILLE` | 200 | since 0.5.0: the least part of every bundle's fees the includer keeps, a constraint on `PROVER_PERMILLE` (below) |
| `WORK_A[1..4]` | 4, 9, 13, 17 | since 0.5.1 (SPEC-209): work weight of System A's proof of a node of `k` inputs (leaves of a sub-bundle, children of a merge), in units of 0.05 s on the reference card. **Provisional:** 0.85 s for a full node on the card, scaled linearly in `k` (derived, not measured per count) |
| `WORK_BI_S`, `WORK_BT_S` | 35, 37 | since 0.5.1: work weight of System B's Internal proof and Top proof of a sub-bundle, whatever its leaf count. **Provisional:** 1.755 s and 1.860 s measured on one GPU for full nodes; the four B node kinds share one constraint-system shape, so the count is taken not to matter (to be measured) |
| `WORK_BI_M`, `WORK_BT_M` | 41, 41 | since 0.5.1: the same for a merge of `k ≥ 2` children (2.036 s and 2.036 s measured); a merge of one carries no record. **Provisional.** Before activation every weight is re-derived on one reference card with a floor-class host (8 cores, 32 GB), each proof kind and input count unloaded, median of ≥ 5 runs, in units of 0.05 s (C-18, restated per proof). `WORK_S` and `WORK_M` of 0.5.0 are retired |
| `PAY_FRAC_BITS` | 16 | since 0.5.0: fractional bits of the fee density in `u_n` (§13.3.3) |
| `CANARY_ROOT_BOUNTY` | `RATCHET_C0 / 20` | the canary-root bounty output, outside the pool |
| `BOUNTY_MIN` | `RATCHET_C0 / 20` | floor of every bounty entitlement |
| `BOUNTY_FREEZE_PERMILLE`, `BOUNTY_SYSTEM_PERMILLE`, `BOUNTY_RECURSION_PERMILLE` | 100, 50, 50 | bounty entitlement as a share of the pool balance (§13.3.4) |
| `BOUNTY_AT_CLAIM` | 100,000,000 (1 YEC) | the most a canary claim is paid at its own transaction (SPEC-105) |
| `BOUNTY_NET_LAMBDA` (`λ`) | 2 | the deferred bounty is reduced by `λ` times the measured over-claim (SPEC-105) |
| `CANARY_RESERVE_INIT` | `RATCHET_C0 / 10` | the canary reserve at activation, outside the pool; replaces 0.3's four bounty outputs of `RATCHET_C0 / 40` (SPEC-106) |
| `CANARY_RESERVE_PERMILLE` | 20 | share of every block's applied Yugen fees paid into the canary reserve (SPEC-106) |
| `FROZEN_CLAIM_WINDOW`, `FROZEN_LATE_WINDOW` | 8,064, 40,320 | frozen-mode claim window, then the late window |

Constraints a release MUST keep: `OUTFLOW_CAP_PERMILLE < 1000` and
`OUTFLOW_IMMEDIATE_PERMILLE ≤ 1000` (S-5: a cap equal to the value cap lets one window empty a
full pool); `OUTFLOW_FEE_PERMILLE ≤ 1000`; `OUTFLOW_FEE_EXCESS_PERMILLE ≤ 1000`; `CANARY_ROOT_BOUNTY ≤ BOUNTY_MIN`; `CANARY_CLAIM_MIN ≤ BOUNTY_AT_CLAIM`;
`BOUNTY_NET_LAMBDA ≥ 2`; every work weight at most 63 (since 0.5.1; the bounds of §13.3.3 rest on it);
`PROVER_PERMILLE + CANARY_RESERVE_PERMILLE + MINER_MIN_PERMILLE ≤ 1000` (since 0.5.0;
0.4.9's `HOST_SHARE_MAX_PERMILLE + CANARY_RESERVE_PERMILLE ≤ 1000` is deleted);
`CANARY_RESERVE_INIT ≥ 4 × BOUNTY_AT_CLAIM`; `EXIT_REVEAL_MIN > REORG_DEPTH_MAX` and
`EXIT_REVEAL_MIN ≥ ANCHOR_WINDOW + 16` (§2); `EXIT_REFRESH_LEAD < EXIT_REVEAL_MAX`;
`10 × HALT_SIGNAL_NEED ≥ 8 × HALT_SIGNAL_WINDOW`. What the bounties do and do not guarantee
against a forger is stated, with the inequality, in §13.3.4.

**Fee constraint (SPEC-158, SPEC-166, SPEC-167; the step 0.7 models' calibration constraint).** A
release MUST state the honest load it is designed for **as fee income per block**: `x_h`, the fee
income (zatoshi, after the reserve share, §13.3.3) of the fullest block the release is designed
for, at the fee rate expected at that load (fees rise when blocks fill, so a transfer count at
`BASE_FEE` is not a load: 581 bundled transfers bind at `BASE_FEE`, 72 at `8 × BASE_FEE`). It MUST
then meet, at every value cap from `RATCHET_C0` to `RATCHET_CMAX`,

```
kf + af ≥ x_h,   kf = floor(floor(K × OUTFLOW_FEE_PERMILLE / 1000) / OUTFLOW_WINDOW),
                 af = floor(floor(K × OUTFLOW_FEE_EXCESS_PERMILLE / 1000) / OUTFLOW_WINDOW)
```

with `K` the window's gross cap at that value cap, and state the load `x_k ≤ kf` that is paid in
full whatever the window's withdrawals (the part above `kf` is paid only while `G` has room,
§13.3.5). The budget is per block (§13.3.5), so the constraint is per block and binds on the
fullest block, not on the window's average: with fee income 1, 1, 1, 5 in a window of four, the
fullest-block reading pays every unit and a window-total reading would cut the burst (the models'
functional check, question (a) of their re-check at 0.4.1). 0.4.1 wrote the same constraint as
`OUTFLOW_FEE_PERMILLE ≥ 1000 × F_h / K` with `F_h = OUTFLOW_WINDOW ×` the honest fee income of one
block, which is this constraint up to rounding and without `af`. Fee income does not grow with the
cap while `K` does, so the constraint is tightest at `RATCHET_C0` and loosens as the ratchet runs.
The cost of `OUTFLOW_FEE_PERMILLE` is a forger's rate: a forger who has broken both proof systems
extracts at most `K × (1 + OUTFLOW_FEE_PERMILLE / 1000)` a window (§13.3.5, §13.3.10), `1.25 K` at
250 against `2K` at 0.4's 1000; `OUTFLOW_FEE_EXCESS_PERMILLE` adds nothing to it, since the excess
is counted inside `K`, and costs honest withdrawal capacity instead (at most `af` a block,
`φ × K / 1000` a window, taken from `K`). *At the provisional values (informative, recomputed from
§13.3.5 and §16.2; `safety.json` kinds `fee-budget` and `fee-fill`):* at `RATCHET_C0` (`K` =
2,625 YEC) `kf` = 56,966,145 and `af` = 113,932,291 zatoshi, so `kf + af` = 170,898,436 zatoshi
(about 1.709 YEC); a bundled transfer at `BASE_FEE` brings 98,000 zatoshi of fee income, so a
block is paid in full up to **581** such transfers whatever `G` holds and up to **1,743** while `G`
has room (217 at `8 × BASE_FEE`); §16.2's full block (4,345) brings 4.2581 YEC. A new pool's honest
volume is expected far below either; that is an expectation, not a measurement, and step 1.7
replaces it with one.

**Incentive constraints (SPEC-130; finding I-3 of the step 0.13 models, provenance: Original,
the Ycash developers, 2026, `yugen-models` `models/horizon.py`).** A release MUST state the
detection horizon `N_d` (in outflow windows) and the least pool fraction `β` (pool `B` over the
value cap `c`) for which the bounty is to make firing a canary at once the best strategy, and
its parameters MUST then meet, for every value cap `c` from `RATCHET_C0` to `RATCHET_CMAX`, every
pool `B` with `β·c ≤ B ≤ c` and every `N ≤ N_d`, with `L = 0`:

```
K = floor(c × OUTFLOW_CAP_PERMILLE / 1000),   Ks = floor(K × OUTFLOW_IMMEDIATE_PERMILLE / 1000)
m = ceil(EXIT_MATURITY / OUTFLOW_WINDOW)
Q(N) = min(B,  N·Ks + max(0, N − m)·(K − Ks))           most a forger has spent after N windows
E = max(BOUNTY_MIN, floor(B × BOUNTY_FREEZE_PERMILLE / 1000)),   n = min(BOUNTY_AT_CLAIM, E)
A = (CANARY_ROOT_BOUNTY − BOUNTY_AT_CLAIM) + (CANARY_RESERVE_INIT − 4 × BOUNTY_AT_CLAIM)
D = min(E − n, A + L)                                     what firing at once pays beyond n

(R1)  Q(N) ≤ D
(R2)  L = 0  or  E − n ≥ A + L
(R3)  BOUNTY_NET_LAMBDA ≥ 1   (BOUNTY_NET_LAMBDA ≥ 2 above keeps it)
```

`A` is the bounty sources outside the pool at activation (§13.3.4: the canary-root output's
rest and the reserve's free part); fee income only raises it, so the activation value is the
one to check. `L` is honest value never claimed in a settlement, which consensus cannot
measure (§13.3.4, item 1): with `L > 0` the region needs R2, and the gain over firing at once
is at most `L`. Within R1 to R3, with the settlement rule of §13.3.9, no quiet theft over up
to `N` windows followed by firing pays more than firing at once (`yugen-ref`
`safety::incentive_region`, `safety.json` kind `incentive-region`, checked against the models'
closed form at every vector).

What the inequalities say, plainly:

- **At the provisional values above they hold for one outflow window only** (`N_d = 1`), and
  only with the pool at least `κι/σ = 0.125 × 0.25 / 0.1 = 31.25 %` full (a little more, by
  `n`), except at caps up to about `1.6 × RATCHET_C0`, where `BOUNTY_MIN` alone covers one
  window's `Ks` (and for pools below `BOUNTY_MIN − n`, which hold less than the bounty). R1 as
  written, with `A` the sources outside the pool, holds only up to a value cap of about `4.79 ×
  RATCHET_C0`, above which `Ks` exceeds `A`. **R1 is a sufficient condition, not the region
  itself** (SPEC-149, model finding I-5): since SPEC-127 the pool holds the funded note's
  `CANARY_VALUE`, nobody can claim it while the note is unspent, and the root can be fired only
  while it is unspent (spending it freezes the pool), so the settlement's remainder `R`, the third
  bounty source (§13.3.9), holds it whenever the root is fired. What firing the root at once pays
  beyond `n` is therefore `min(E − n, A + CANARY_VALUE + L)`, and with the note counted the region
  reaches a value cap of about **`6.32 × RATCHET_C0`** (132,671 YEC: `Ks ≤ A + CANARY_VALUE`) with
  one window (`yugen-models` `horizon`, cap `6 C0` full clean, `6.5 C0` violated, both checkers).
  A release may check its parameters against R1 as written (sufficient) or against the counted
  form; either way it states which.
- **The funded-note case.** A forger who broke both systems can instead spend the funded note at
  once, which pays it `CANARY_VALUE + min(E − n, A + n)`: against that act the region is wider
  (every pool up to about `3.12 × RATCHET_C0`, and above it a least pool fraction from 16.1 % at
  `3.14 C0` rising to 23.7 % at `6.3 C0`), but a forger who fires during a pause has only the
  root (the funded-note spend is a transfer), so R1 is stated for the root. For `N = 2` they fail at every cap for every pool above `BOUNTY_MIN`, full pool included
  (`Q(2) = min(B, 0.15625 c)` against `E − n < max(BOUNTY_MIN, 0.1 B)`).
- **No setting covers every horizon**: `Q(N)` grows with `N` up to `B`, while `D ≤ E ≤ σB < B`.
  A release chooses `N_d`; quiet theft over a longer horizon is bounded by §13.3.5, not by the
  bounty.
- **The reserve must grow with the cap.** R1 needs `A ≥ Q(N_d)` at the largest cap, and `Q`
  is a share of the cap while `A` is a fixed amount at activation: `CANARY_RESERVE_INIT` and
  `CANARY_ROOT_BOUNTY` sized for `RATCHET_CMAX`, or a reserve share of fees calibrated to
  reach it before the cap does, or a ceiling a release raises only together with the reserve.
- **Informative example, not the chosen values.** The calibration point the models checked
  clean (`yugen-models` `horizon/I-2 fix, calibrated`, 290,602 states in both checkers):
  `OUTFLOW_CAP_PERMILLE = 20` (`κ = 0.02`), `OUTFLOW_IMMEDIATE_PERMILLE = 250`,
  `BOUNTY_FREEZE_PERMILLE = 150` (`σ = 0.15`), sources `A = 0.35 c`, maturity of two windows,
  six windows, full pool (`safety.json`, `calibrated-example-c0-full-six-windows`: `Q(6) =
  0.09 c ≤ D`). It meets R1 for a full pool only; at half full it fails
  (`calibrated-example-c0-pool-50-percent-six-windows`). Step 1.7 chooses the values.

#### 13.3.2 Turnstile and undo data (SPEC-42; T-1, T-2)

- The node keeps the pool balance `B` (per asset; YEC only in version 0). **At activation
  `B = CANARY_VALUE`** (SPEC-127, model finding K-2): the activation block appends the funded
  canary note `cm*` as leaf 0 (§13.2) and deposits its value from the activation parameters'
  funding, as it creates the canary-root bounty output and the canary reserve (§13.3.4), so
  that every note in the tree is backed from the first block (Theorem V′ of
  `statement-theorem.md`: `Σ S = B − (exits accepted but not yet released)`). After
  activation it changes only as follows (SPEC-96, SPEC-97, SPEC-100; models B-1, B-2, O-1):
  - an applied leaf or bundled transfer changes it by `vb_in − vb_out − fee`, a queued
    withdrawal included: a queued withdrawal is debited once, when it is applied;
  - a released exit claim (normal mode) debits its amount, whether its output is immediate,
    maturing or queued;
  - frozen-mode entry credits the amount of every output and queue entry it voids (fee
    income and host outputs included), so that `B_f` backs the claims voiding creates;
  - serving a queue entry does **not** change it: serving counts the entry to `G` and starts
    its output's maturity.

  A canary claim of any kind does not change it (§13.2). A block that would take `B` below
  zero at any transaction is invalid. Coinbase outputs MUST NOT pay into the pool. (Version 0.3
  read "a served queue entry debits its amount", which with the debit at application took a
  queued withdrawal from `B` twice; and voiding moved no value, so voided outputs were claims
  on a pool that did not hold them. Versions 0.3.1 to 0.3.3 did not state `B` at activation,
  and Theorem V′ read `Σ S = B + CANARY_VALUE − …`, so `B` did not hold the funded note's
  value: a forger who spent only the funded note, forging no value, was paid its exempt
  withdrawal from honest value and claimed its output notes from it too, and the honest
  holders paid up to `CANARY_VALUE` for the act the bounty rewards; `safety.json` kind
  `funded-note-firing`, rule `0.3.3`.)
- A transfer's two nullifiers differ (C0, §7.1).
- **Undo data.** For each block the node records, per Yugen transaction, the indices of the
  transfers that were applied, the nullifiers each added (including those of exit reveals), the
  number of commitments appended, `B` before the block, the window totals `G` and `I` (version 0.4 also kept the window's fee outflow `F_w`, which
  0.4.1 drops with the window fee counter, SPEC-156: the fee budget is per block and needs no
  state), and the window index before the block (every block, with or without a bundle: SPEC-98, model B-3),
  the queue as it was (entries served, added or voided), the outputs whose maturity serving
  started, the outputs voided and the claims voiding made, the canary reserve before the
  block, and the exit, pause, bundle-only-halt, system-canary, bounty-claim and frozen-mode
  state changes (since 0.4.2 including a network upgrade's clear and re-arm of canary records and
  `unfired` at its activation block, SPEC-163, SPEC-164; the fee excess is in `G`, SPEC-167). For a bundle it records, in addition, the transparent inputs spent (with
  their coins) and the transparent outputs created, which are those of applied transfers only
  (§15.6, B9); since 0.5.5 its applied mask also records the S2 skips a rule module decided
  (a tracked coin, SPEC-215) and the coinbase-coin skips (SPEC-216), and re-validating an active-chain
  block reads the module's decisions from it (§15.6). Disconnecting a block reverses exactly what the record lists. It
  MUST NOT derive the nullifiers to remove from the transactions' contents: a skipped transfer
  carries a nullifier that an earlier transfer spent, and removing it would un-spend that note
  (T-2).

#### 13.3.3 Provers' pay in a bundle (SPEC-43, SPEC-76, SPEC-202, SPEC-204; T-3)

Since 0.5.0 a bundle pays its provers by work, not by a share a host names (SPEC-202, bundle mining),
and since 0.5.1 the unit of work is one proof (SPEC-207, SPEC-209). Every **record node** of the tree
carries a record list (§15.2): every sub-bundle and every merge of `k ≥ 2` children; a merge of one
child carries none and is paid nothing. A **record** `q` is one slot of one record node `n(q)`: slot
`A` is System A's proof of the node, slots `I1` and `I2` System B's Internal proofs, slot `T` System
B's Top proof. A record with an empty script is **unclaimed**. Per bundle `b`, over its applied
transfers (a skipped transfer contributes nothing anywhere), with the ranges of §15.4:

| Symbol | Definition | Bound |
|---|---|---|
| `F_b` | sum of the applied transfers' fees (§16.1, `LEAF_PROOF_FEE` included) | ≤ 4,096 × 940,300 < 2^32 |
| `POT_b` | `floor(PROVER_PERMILLE × F_b / 1000)` | < 2^32 |
| `c(t)` | class fee of transfer `t`: `BASE_FEE × 2^fee_class(t)` (§7.1, §16.1), **without** `LEAF_PROOF_FEE` | ≤ 800,000 |
| `L_n` | number of applied transfers under node `n` | ≤ 4,096 |
| `F_n` | `Σ c(t)` over the applied transfers under `n` | < 2^32 |
| `w_q` | the weight of record `q` of a node of `k` inputs: slot `A`: `WORK_A[k]`; slots `I1`, `I2`: `WORK_BI_S` (sub-bundle) or `WORK_BI_M` (merge); slot `T`: `WORK_BT_S` or `WORK_BT_M` | ≤ 63 (§13.3.1) |
| `u_q` | `floor(w_q × F_n × 2^PAY_FRAC_BITS / L_n)` with `n = n(q)` if `L_n > 0`, else 0; the product `w_q × F_n × 2^16` < 2^6 × 2^32 × 2^16 = 2^54 | ≤ 63 × 800,000 × 2^16 < 2^42 |
| `U_b` | `Σ u_r` over every record `r` of every record node of `b`, claimed or not | ≤ 5,460 × 2^42 < 2^55 |
| `pay(q)` | `floor(POT_b × u_q / U_b)` if `U_b > 0`, else 0; the product `POT_b × u_q` < 2^74 | ≤ `POT_b` |

The arithmetic is exact in integers with intermediates of at least 128 bits; the integer form is
normative (`safety.json` kind `host-fees`, HF-1: the exact rational would pay 132,000 where the rule
pays 131,999). The bounds: `F_n ≤ 4,096 × 800,000` < 2^32; a node's density `F_n / L_n` is at most
800,000, so `u_q ≤ w_q × 800,000 × 2^16`; a tree has at most 1,365 record nodes of at most 4 records,
5,460 records (< 2^13); no intermediate exceeds 2^74, and none is negative. The bound on `F_b` rests
on `LEAF_PROOF_FEE` (provisional, SPEC-140): a release that moves it re-checks the bound; a release
that moves a weight keeps it at most 63. `Σ pay(q) ≤ POT_b` because `Σ u_q = U_b`. A claimed record's
pay is **owed to its script**; an unclaimed record's pay, the truncation residue `POT_b − Σ pay(q)`
and the rest of `F_b` stay with the includer (the block's miner).

- **Fair by work.** When every transfer has one class, `pay(q)` is `POT_b × w_q / Σ w_r` up to
  truncation: each proof gets its share of the work (HF-2: 25,660 for a System A proof of weight 17,
  61,886 for a merge's B proofs of weight 41). Classes are priority: a node over class-3 transfers has
  8 times the density of one over class 0 and pays 8 times as much for the same work.
- **One node, several provers.** The records of one node share its `L_n` and `F_n` and differ only in
  weight; a prover that made several proofs of a node, or of several nodes, names its script in each
  slot and is paid the sum (one output a block, below).
- **In the bundle in which it lands.** A record pays only if its node is in the bundle as published,
  and what it pays depends on that bundle (`POT_b`, `U_b`), not only on its own node (§15.4).
- **`LEAFFEE` (SPEC-202).** A bundled transfer that carries `LEAFFEE` (§16.1) counts its full fee in
  `F_b`, so in `POT_b`, and only its class fee in `F_n`: the surcharge is paid to every prover of the
  bundle by work, and the density stays within the four class values.
- **Merges of one.** A merge of one child has no record list (§15.2), so wrapping a node in merges
  earns nothing.
- **No level weight, no pay for duplicates (SPEC-210).** The weight of a record does not depend on
  the node's depth: depth is the assembler's choice and says nothing consensus can check about
  urgency. A proof that is not in the published tree (a speculative duplicate that lost) has no
  record and is paid nothing by consensus. What a bundling node or pool may do instead is in
  Appendix B (placement, standby payments from the includer's part).

**Payment (node rule).** For a block, let `P_s` be the sum, over its bundles in block order and their
claimed records in record order (nodes in preorder, a node's slots in the order `A`, `I1`, `I2`, `T`;
§15.4), of the pay owed to script `s`; the scripts are taken in **first-paid order**, the order in
which a claimed record with `pay(q) > 0` first names them. With `F` the
block's applied Yugen fees (leaf and bundled), `floor(F × CANARY_RESERVE_PERMILLE / 1000)` is paid
into the canary reserve (§13.3.4) and is no output; the rest, `x = F − floor(F ×
CANARY_RESERVE_PERMILLE / 1000)`, is the block's **fee income**. Since 0.4 the pool's fee outflow is
budgeted (§13.3.5, "Fee outflow"; SPEC-148), and since 0.4.1 per block (SPEC-156): of `x`, `p =
min(x, kf)` is paid out, with `kf = floor(Kf / OUTFLOW_WINDOW)` the block's fee budget, and since
0.4.2 up to `af` more counted to `G` (SPEC-167, `p = p0 + e` in §13.3.5), and `x − p` is paid into
the canary reserve. The **value** of script `s` is `v_s = floor(P_s × p / x)` (`x > 0`; exactly `P_s`
while the budget does not bind, `p = x`; the product `P_s × p` < 2^128). The **record run** is the
list of `(s, v_s)` with `v_s > 0`, in first-paid order: a script whose value is 0 has no output and
its pay stays with the includer (no zero-value output). The coinbase MUST carry the record run as
§13.3.12 says, and the miner's Yugen fee income is `p` less the run's values. These outputs are fee
income from Yugen transfers: they mature and can be voided as §13.3.5 says, like any coinbase
output of Yugen fee income. `safety.json` kinds `fee-outflow`, `fee-outflow-window` and
`fee-budget` fix the outflow arithmetic; kind `host-fees` HF-1 to HF-10 the pay (HF-9: single slots
claimed; HF-10: the largest density).

**Miner floor (stated against `p`).** Every `POT_b ≤ PROVER_PERMILLE × F_b / 1000`, so `Σ_s P_s ≤
600/1000 × F`, and `x ≥ F × 980/1000`; the run's values add up to at most `p × 600/980`, and the
includer keeps at least `p × (1 − 600/980) = p × 380/980`, more than 387‰ of `p`. The constraint
`PROVER_PERMILLE + CANARY_RESERVE_PERMILLE + MINER_MIN_PERMILLE ≤ 1000` (600 + 20 + 200, §13.3.1)
keeps it above `MINER_MIN_PERMILLE` of the bundle fees in every case; the floor is of `p`, not of
`F`, when the budget binds.

Retired in 0.5.0: the host's share and its cap `HOST_SHARE_MAX_PERMILLE`, the explicit-range host-fee
list of 0.4.9 (`Overlap`, `Gap`, `Range` and `Share` as host-fee errors; ranges follow from the
counts, §15.4), and the constraint `HOST_SHARE_MAX_PERMILLE + CANARY_RESERVE_PERMILLE ≤ 1000`. The
design's `MERGE_PERMILLE` (a fixed merge share, revision 3) was never in the specification and is not
introduced. Retired in 0.5.1: the node weights `WORK_S` and `WORK_M` (one weight a node), replaced by
the per-proof weights.

#### 13.3.4 Canaries and their bounties (SPEC-44, SPEC-84, SPEC-102, SPEC-105 to SPEC-107, SPEC-127, SPEC-129 to SPEC-131; S-1, R-14, R-15, C-1, K-1, I-1, K-2, I-2, I-3)

| Canary | Fires when | Takes effect at that transaction as | Paid at the claim from | Share |
|---|---|---|---|---|
| canary root | a valid canary-root claim (§13.2) | frozen mode | the canary-root bounty output (`CANARY_ROOT_BOUNTY`) | `BOUNTY_FREEZE_PERMILLE` |
| funded note | `nf*` enters the nullifier set | frozen mode | the pool: the spend's exempt withdrawal | `BOUNTY_FREEZE_PERMILLE` |
| system A, system B | a valid single-system claim (§13.2.1) while the other system's break does not stand | canary pause (§13.3.7) | the canary reserve | `BOUNTY_SYSTEM_PERMILLE` |
| system A, system B | a valid single-system claim while the other system's break stands (K-1) | frozen mode | the canary reserve | `BOUNTY_FREEZE_PERMILLE` |
| recursion A, recursion B | a valid recursion claim (§13.2.2) | bundle-only halt (§13.3.11) | the canary reserve | `BOUNTY_RECURSION_PERMILLE` |

- Every effect holds **from that transaction**: each later transaction of the same block is
  validated in the new state. Each of the six canaries fires at most once.
- The funded canary note may be spent only by a leaf transfer whose `vb_out` is exactly
  `BOUNTY_AT_CLAIM` (SPEC-107); that withdrawal is exempt from the outflow cap, exit maturity
  and voiding, so its finder is paid although the pool freezes in the same transaction (R-14).
  The rest of the note's value stays in the pool, in the transfer's output notes, and is
  claimed in the settlement like any note. Both are paid from the note's own value, which the
  pool holds from activation (`B = CANARY_VALUE`, §13.3.2, SPEC-127), so firing the funded
  note alone costs the honest holders nothing (model K-2: `FiringAloneCostsAliceNothing`).
  (Version 0.3 required `vb_out ≥ CANARY_VALUE` with
  no upper limit: whoever can spend the note, which takes a forged proof, could withdraw the
  whole pool balance, exempt from every limit, in the transaction that freezes it.)
- Bounty outputs and the canary reserve are outside the pool; a claim never changes the pool
  balance (C-1).
- **Entitlement.** With `B` the pool balance before the firing transaction, the finder's
  entitlement is `E = max(BOUNTY_MIN, floor(B × share / 1000))`: a share of the pool, with a
  floor for a small pool.
- **Paid at the claim** (SPEC-105, the lead architect's rule for I-1): `now`, the claim's
  transparent output total, which the claim rules bound by `CANARY_CLAIM_MIN ≤ now ≤
  BOUNTY_AT_CLAIM` (for the funded note, its exempt withdrawal, exactly `BOUNTY_AT_CLAIM`).
  It is enough for fees and nothing more.
- **Bounty claim.** The rest, `E − now`, is recorded as a bounty claim for the script of the
  firing transaction's first transparent output. A freezing canary's bounty claim is paid only
  by the frozen-mode settlement, last, net of `λ = BOUNTY_NET_LAMBDA` times the measured
  over-claim (§13.3.9). A pausing canary's bounty claim (single-system or recursion) is paid
  from the canary reserve by the release that confirms the break, at that release's
  activation height; if the pool enters frozen mode first, it is settled with the others in
  §13.3.9.

**The canary reserve (SPEC-106).** A consensus balance `Rc` outside the pool, like the pool
balance `B` a value held by the chain rather than in any output.

- `Rc = CANARY_RESERVE_INIT` at activation, funded as the activation parameters fund the other
  bounty outputs (SQ-47); it replaces the four 0.3 bounty outputs of the single-system and
  recursion canaries, whose sum it equals.
- Every block adds `floor(F × CANARY_RESERVE_PERMILLE / 1000)`, `F` being the block's applied
  Yugen fees (§13.3.3). That amount was already debited from `B` as fee; it is not paid to the
  coinbase.
- The reserve keeps back `BOUNTY_AT_CLAIM` for each of the four pausing canaries that has not
  fired: its **free** part is `max(0, Rc − unfired × BOUNTY_AT_CLAIM)`. Since `Rc` starts at
  `CANARY_RESERVE_INIT ≥ 4 × BOUNTY_AT_CLAIM` and only claims spend below the free part, every
  pausing canary's claim can be paid at its transaction whatever was paid before.
- A pausing canary's claim pays its outputs (`now`) from `Rc` and lowers `unfired` by one.
- **Re-arm (SPEC-164, since 0.4.2).** When a network upgrade clears the record of a single-system
  canary (or a recursion canary) that has fired (§13.2.1, SPEC-163), at its activation height and
  before anything else the activation block does with the reserve: `unfired` rises by one, and the
  upgrade's activation funding brings `Rc` up to `unfired × BOUNTY_AT_CLAIM` if it is below, funded
  as the activation parameters funded `Rc` at Yugen's activation (SQ-47). Before the clear `Rc ≥
  unfired × BOUNTY_AT_CLAIM` (below), so the funding is at most `BOUNTY_AT_CLAIM` a re-armed canary;
  then the release's confirmed bounty claims are paid from the free part, which already excludes the
  re-armed canary's amount. So every unfired canary's claim stays payable at its transaction across
  any number of upgrades (`safety.json` kind `canary-reserve-rearm`).
- A release that confirms a pausing canary's break pays its bounty claim from the free part,
  in firing order, as coinbase outputs of the release's activation block (like the provers' record run,
  §13.3.3); what the free part cannot cover stays recorded and is paid at the end of each later
  block as the reserve grows, in firing order, until it is paid in full or settled in frozen
  mode.
- At a frozen-mode settlement the free part is a bounty source (§13.3.9).
- Conservation: transparent value plus `B` plus `Rc` plus the unspent bounty outputs changes
  only by burns (exit commit fees), by coinbase subsidy, and by the activation funding of each
  network upgrade: Yugen's, which creates `B = CANARY_VALUE`, `Rc` and the canary-root output
  together (SPEC-127), and a later upgrade's, at most `BOUNTY_AT_CLAIM` for each canary it re-arms
  (SPEC-164; stated since 0.4.3, SPEC-172, model finding R-2); exactly so from activation. The undo
  data records `Rc` and `unfired` before each block.

**What the bounty guarantees (I-1, I-2).** For a freezing canary, write `E` for the
entitlement, `now` for what the claim pays at once, `λ = BOUNTY_NET_LAMBDA`, `O` for the
over-claim measured at settlement and `A` for what the bounty sources hold (§13.3.9). Since
0.3.4 the deferred part is capped by its sources before it is netted (SPEC-129), so a finder
who first takes `T > 0` out of the pool with forged transfers and then fires receives at most

```
P(T) = T + now + max(0, min(E − now, A) − λ·O)
```

and, with `D = min(E − now, A)` (what firing at once pays beyond `now`), the theft measured in
full (`O = T`) and `λ = 2`:

```
λ·T ≤ D:   P(T) = now + D − (λ − 1)·T = now + D − T  <  now + D = P(0)
λ·T > D:   P(T) = T + now,  which is  < P(0)  exactly when  T < D
```

So firing at once strictly beats stealing first and then firing for every theft `0 < T < D`,
whatever the horizon over which `T` was taken, and whether or not the sources hold the whole
entitlement. For `T ≥ D` the deferred part is netted to zero and firing adds only `now` to the
theft: the bounty no longer competes with continued theft, and what limits that theft is the
outflow bound of §13.3.5, not the bounty. (Versions 0.3.1 to 0.3.3 paid `min(max(0, E − now −
λ·O), A)`, netting first: once the sources held less than `E − now`, which they do from a full
pool of about `1.5 × RATCHET_C0` unless fees have grown the reserve, a theft with `λ·T ≤ E −
now − A` was netted against value the sources could not pay and cost the finder nothing,
`P(T) = T + now + A > P(0)`; model finding I-2, `safety.json` kind `bounty-netting-trace`.) A
forger who steals for `N` windows before anyone else fires takes at most `Q(N)` (§13.3.1);
firing at once dominates stealing first for `N` windows exactly within the incentive region
R1 to R3 of §13.3.1 (SPEC-130, model finding I-3), which at the provisional values holds for
one window only, and only with the pool at least 31 % full; the lead architect sets the
parameters for the detection horizon the design relies on (step 1.7).

**What "measured over-claim" is.** `O = max(0, V + CANARY_VALUE × u − B_f)` at the end of
the late window, where `V` is the total face value of every frozen-mode claim of rounds 1 and 2
(note exits, voided outputs and queue entries, exit claims released in frozen mode), `B_f` is
the pool balance at the freeze after the voiding credit (§13.3.2), and `u = 1` while the funded
canary note is unspent (`nf*` not in the nullifier set at the end of the late window), else 0
(SPEC-131). It counts theft wherever the stolen value went:

- value that left the pool before the freeze, by a withdrawal, a released exit claim (now a
  withdrawal, O-1), or a fee or host output, was debited from `B` through the turnstile and
  the outflow records, so `B_f` is short by it while the honest notes it was taken from still
  claim their face value;
- value still in the pool as forged notes counts when the forger claims them;
- unmatured outputs and queue entries are credited back to `B` and claimed at the same
  amount, so voiding neither adds to nor hides an over-claim (B-2);
- the funded canary note's value is in `B` from activation (SPEC-127) and nobody can claim it
  while it is unspent (its spend and its exit both need an opening of `auth*`), so the term
  `CANARY_VALUE × u` counts it as claimed. Without the term it would sit in `B_f` as honest
  value never claimed (item 1 below, with `L = CANARY_VALUE`) and hide a theft of up to
  `CANARY_VALUE` from `O`: a forger who stole `T ≤ CANARY_VALUE` and fired the canary root
  would keep the whole deferred part (`safety.json` kind `canary-value-masking`: at a full pool at
  `RATCHET_C0`, 21,000 YEC with the note, stealing 500 YEC and firing paid 2,550 YEC against
  2,100 for firing at once, and pays 1,550 under the term; SPEC-149, model finding V-1). Once the note
  is spent its value is in its output notes, which are claims like any other, and once it
  exits its claim is in `V`; either way `u = 0`.

What can hide theft from `O`, and what closes it:

1. **Honest value that is never claimed.** With `L` the face value of honest notes and voided
   outputs not claimed by the end of the late window, `O = T − L` (floored at 0), and a finder
   who stole `T ≤ L` keeps the whole deferred part the sources hold. Outside the regime
   `T ≥ D` above, the gain over firing at once is at most `L` (zero while the sources bind,
   `E − now ≥ A + L`: incentive constraint R2 of §13.3.1). Consensus cannot measure `L` (note
   values are hidden); the unspent funded note, whose value is known, is counted instead
   (SPEC-131, above). Partly closed by
   the 48,384 blocks of the two windows and a wallet rule: in frozen mode a wallet commits and
   reveals every note it holds so that each claim is released within `FROZEN_CLAIM_WINDOW`.
   Lost keys and abandoned notes remain; listed for the lead architect.
2. **Censored reveals.** A forger who also controls block production can keep honest reveals
   out of both windows, which raises `L` by force. The late window is long (40,320 blocks), so
   this needs sustained majority censorship, which also blocks every other use of the chain;
   listed for the lead architect with item 1.
3. **Theft through exits held in the hold.** Closed: X-4's fix (SPEC-103) leaves no claim held
   past the late window by a third party.
4. **A bounty taken while forging goes on.** A forger who broke both leaf systems and fires
   both single-system canaries now freezes the pool at the second claim (K-1), and both
   bounty claims are netted at the settlement. One who fires only one of them pauses the pool
   and could forge once the pause ends, then collect that canary's deferred part from the
   release that confirms the break, which is not netted because nothing is measured before a
   freeze. Partly closed: the forgery needs the other system broken too, which nobody has
   shown; theft before the release is bounded by §13.3.5; miners may renew the canary pause
   (§13.3.7) until the release comes, which leaves no window to forge in. Listed for the lead
   architect: whether a confirming release pays the deferred part only after the pool has
   stayed paused until it, or only at a later settlement.
5. **Theft paid out as bounty.** Bounty claims are paid after every holder's claim and from the
   remainder; a bounty claim is never a frozen-mode claim and never counts in `V`. Closed.

#### 13.3.5 Outflow: gross cap, immediate budget, maturity, queue (SPEC-45; S-5, S-6, Q-1)

Window `w(h) = floor((h − h_act) / OUTFLOW_WINDOW)`, `h_act` the activation height. Per window
the node keeps the gross outflow `G` and the immediate outflow `I`, both starting at 0, and the
window's two limits, fixed at its first height `h_w = h_act + w × OUTFLOW_WINDOW` (SPEC-83):

```
K  = floor( cap(h_w) × OUTFLOW_CAP_PERMILLE / 1000 )
Ks = floor( K × OUTFLOW_IMMEDIATE_PERMILLE / 1000 )
```

in integers of at least 128 bits. Both grow with the value cap, so the cap on outflow keeps its
proportion to the value the pool may hold (model S-5); at activation they equal the fixed
amounts of version 0.2.2 (`RATCHET_C0 / 8` and `RATCHET_C0 / 32`). They are read at `h_w` so
that one window has one `K`: a withdrawal's class never depends on where in the window the
ratchet stands. A withdrawal in a bundle is classified at its place in the evaluation order of
§15.6, exactly as a leaf transfer at that place would be.

- **Gross cap.** Every proof-based withdrawal (`vb_out`), every served queue entry and every
  released exit claim counts to `G` at its full amount, an entry when it is served, not when
  it is queued, and since 0.4.2 a block's fee excess counts to `G` (SPEC-167, "Fee outflow"
  below; since 0.4.3 not to the maturity trigger, SPEC-170); deposits never reduce `G` (a net cap let a thief spend honest deposits as
  allowance).
- **Withdrawals.** A proof-based withdrawal (leaf or bundled) and, in normal mode, a released
  exit claim (X8; SPEC-100, model O-1) are withdrawals. A withdrawal of amount `a > K` is
  **invalid** (SPEC-99, model B-4): it could never be served, and a queue served in order
  would wait behind it for good, locking every later entry; in a bundle this is a failure of
  the bundle, not a skip (§15.6). For a released exit claim X1 already refuses the reveal, so
  a release is never above `K`. Wallet rule: a wallet splits a withdrawal above `K` into
  transfers of at most `K` each, in different windows if need be.
- A withdrawal of amount `a ≤ K`: if `G + a > K` it is **queued**; else, if `a ≤ τ` and
  `I + a ≤ Ks`, it is **immediate** (`G += a`, `I += a`); else it **matures** (`G += a`): its
  transparent outputs are spendable only after `M` unpaused blocks. Splitting a large
  withdrawal into small ones therefore buys nothing beyond `Ks` per window. In every case `B`
  is debited at that point (§13.3.2), once.
- **Maturity (SPEC-170, SPEC-171; model findings M-1, M-2).** `M = EXIT_MATURITY`, or `2 ×
  EXIT_MATURITY` (never more, R-34) when the **trigger outflow** of the output's block exceeds
  `MATURITY_DOUBLE_PERMILLE` permille of `B` at the start of that block (in integers, `trigger ×
  1000 > B × MATURITY_DOUBLE_PERMILLE`). The trigger outflow of the block at height `h` is
  everything counted to `G` in the `OUTFLOW_WINDOW` blocks before it, heights `h −
  OUTFLOW_WINDOW` to `h − 1` (heights before activation count nothing), **less the fee excess
  counted to `G` in those blocks**. The output's own block is not included, so every output of a
  block, the coinbase's fee income included, reads one value whatever its place in the block. The
  `OUTFLOW_WINDOW` blocks slide with `h`; they are not the window `w(h)` of `G`. An output is
  created in the block that applies its withdrawal; **a queued withdrawal's output is created when
  its entry is served**, so its `M` is read at the serving block and runs from it. Maturity counts
  unpaused blocks only (§13.3.7). *Why the blocks before (M-2):* 0.4.2 read the trailing outflow
  "at the output's creation" without saying whether the output's own block counts (and up to
  which transaction; since 0.4.2 the excess is the block's last step, after every output of the
  block) or whether a queued output is created when queued or when served; two nodes reading these
  differently assign different spend heights and fork. *Why less the excess (M-1):* a window's
  excess at full load is up to `K / 2`, 62.5 permille of the cap, above the 50 permille trigger
  against any `B ≤ cap`, so with the excess counted (0.4.2) sustained fee load alone doubled the
  maturity of every honest withdrawal and coinbase: at `RATCHET_C0` from 1,512 bundled transfers a
  block at `BASE_FEE` (34.8 % of §16.2's 4,345) with a full pool, 1,047 (24.1 %) with half of it,
  814 (18.7 %) with a quarter (the models' figures, recomputed here from §13.3.5 and §16.2: a
  block's excess is `x − kf` while below `af`, `x` = 98,000 zatoshi of fee income a transfer, and the
  trigger needs `OUTFLOW_WINDOW × (x − kf) > B / 20`).
  The lead architect's ruling on the fee rule ("Triple pay, same safety", SPEC-167) did not intend
  that cost. The forger's bound below does not use the doubling and holds under both readings (the
  models' `FeeForger`, both checkers, 426,484 and 451,008 states); the excess, counted to `G`,
  still takes room from withdrawals in its window, and a forger's own withdrawals still trigger the
  doubling. Vectors: `safety.json` kind `maturity-trigger` (the output's own block, the block
  before, the far end of the trailing blocks, a queued entry served in a later window, a window of
  full blocks, and the models' trace; each with the 0.4.2 reading and the own-block reading beside
  it). Provenance: the findings and the wording of the window are the models' (Original, the Ycash
  developers, 2026; `yugen-models` `models/feeexcess.py` `FeeQueue`, `tla/FeeQueue.tla`, the fix
  checked clean at 23,944 states in both checkers; `docs/findings.md`, re-check at 0.4.2); "`B` at
  the start of that block" is the models' text and is adopted as written.
- **Fees.** The part of a coinbase that is fee income from Yugen transfers matures like a
  withdrawal (`M` unpaused blocks, not the coinbase maturity) and is voided like one.
- **Fee outflow (SPEC-148, SPEC-156, SPEC-167; model findings O-4, O-5; the models' option (v)).**
  The window's fee budget is `Kf = floor(K × OUTFLOW_FEE_PERMILLE / 1000)`, read with `K` at the
  window's first height, and per block the pool pays out `kf = floor(Kf / OUTFLOW_WINDOW)` of fee
  income outside `G`, and since 0.4.2 up to `af = floor(floor(K × OUTFLOW_FEE_EXCESS_PERMILLE /
  1000) / OUTFLOW_WINDOW)` more inside `G`. Of a block's fee income `x` (after the reserve share,
  §13.3.3), with `G` the window's gross outflow after the block's transactions,

  ```
  p0 = min(x, kf)                       the base: not counted to G
  e  = min(x − p0, af, K − G)           the excess: counted to G (G += e)
  p  = p0 + e                           paid; x − p to the canary reserve
  ```

  is paid: each host output `P_s` becomes `floor(P_s × p / x)` and the miner's part is `p` less
  their sum. The fee outflow is the block's last step on `G` (after its transactions, before the
  next block's queue service), so a block's own withdrawals come first and the excess takes only
  room they left; the next block's queue service then sees the excess in `G`. No window total
  beyond `G` is kept: the rule reads the block, `K` and `G`, and `G` is in the undo record already
  (§13.3.2), so disconnecting a block restores the excess with `G`. A window pays out at most
  `OUTFLOW_WINDOW × kf ≤ Kf` of base (less by at most `OUTFLOW_WINDOW − 1` zatoshi) and its
  excesses together with its withdrawals stay within `K`. *Fee income and `G`:* 0.4 to 0.4.1 kept
  all fee income out of `G`, because a miner could otherwise fill `G` with fee income paid to
  itself at the cost of the reserve share and queue every honest withdrawal (O-4's concern). Since
  0.4.2 only the excess is in `G`, and a miner can fill `G` with it by at most `af` a block it mines
  (`φ × K / 1000` a window if it mined every block), at the cost of the reserve share and of
  everything it pays above `kf + af`; what it delays is honest withdrawals, which queue (served in
  order as later windows reset `G`) and never lose value, and the base `kf` of every other miner
  is untouched. That trade is the lead architect's ruling
  (SPEC-167). *Why a budget (O-4):* every applied
  transfer's fee is debited from `B` (§13.3.2) and paid to the coinbase, and 0.3.4 bounded it by
  nothing below the block weight; a forger collects it as the miner, or as the host of its own
  bundles, from forged transfers that withdraw nothing (`vb_out = 0`, so nothing counts to `G`) and
  pay their fee from honest backing, and at the provisional values fee income could exceed `K` in
  one window as soon as a block carries about 285 bundled transfers at `8 × BASE_FEE`. Value sent
  to the reserve was debited from `B`, so it raises the measured over-claim `O` one for one and the
  sources `A` by as much: with `λ ≥ 2` it never pays a forger. *Why per block (O-5):* version 0.4
  kept one budget a window, `p = min(x, Kf − F_w)` with `F_w` the window's fee outflow so far, so
  the miner of a window's first block could add transfers of its own whose fee income reached `Kf`,
  be paid all of it back as the miner (its cost being the reserve share and the use of its notes
  for `M` blocks), and leave every later miner of the window nothing for including a Yugen
  transfer while other transactions still paid for the same block weight: at 0.4's values `Kf` =
  2,625 YEC for about 54 YEC of reserve share, and honest load at full blocks did the same from the
  617th block of a window. With the budget per block, what a block's miner is paid does not depend
  on any other block. Trace (the models' units: `Kf` 4, windows of 4 blocks, honest fee income 1 a
  block, block 0's miner adds 3 of its own): under 0.4 block 0 is paid 4 and blocks 1 to 3 nothing;
  under 0.4.1 every block is paid 1 and block 0's 3 go to the reserve (`safety.json` kind
  `fee-budget-trace`, with the same at the provisional values: under 0.4 1,151 blocks short, under
  0.4.1 none). Provenance of O-4 and O-5: Original (the Ycash developers, 2026; `yugen-models`
  `models/fees.py`, `Fees04` with the budget per block, 302,820 states, and `FeeIncentive`, both
  checkers clean), unreviewed. *Honest fee income under the budget (provisional values,
  informative):* at `RATCHET_C0`, `K` = 2,625 YEC, `Kf` = 656.25 YEC a window and `kf` =
  56,966,145 zatoshi (about 0.57 YEC) a block. A leaf transfer pays at most `8 × BASE_FEE +
  LEAF_PROOF_FEE = 955,600` zatoshi (0.5.2) and a block holds at most two (W4, §16.2), 1,872,976 zatoshi
  of fee income, so the leaf route never reaches the budget and `LEAF_PROOF_FEE` is unaffected. A
  bundled transfer at `BASE_FEE` brings 98,000 zatoshi of fee income, so a block's budget binds
  above **581 bundled transfers at `BASE_FEE`** (72 at `8 × BASE_FEE`), in that block, whatever the
  window's other blocks hold (`safety.json` kind `fee-outflow-window`, 581 and 582 a block, and kind
  `fee-budget`), and since 0.4.2 the excess pays such a block in full up to **1,743** (217 at `8 ×
  BASE_FEE`) while `G` has room. Miner pay at a fill of §16.2's capacity (4,345 bundled transfers
  at `BASE_FEE`, 4.2581 YEC of fee income a block at 100 %; `safety.json` kind `fee-fill`, `G` with
  room):

  | Fill | Fee income a block | Paid, 0.4.2 (`φ` 500) | Paid, 0.4.1 | 0.4.2 share |
  |---|---:|---:|---:|---:|
  | 10 % | 0.42581 YEC | 0.42581 YEC | 0.42581 YEC | 100 % |
  | 50 % | 2.12905 YEC | 1.70898436 YEC | 0.56966145 YEC | 80.2 % |
  | 100 % | 4.25810 YEC | 1.70898436 YEC | 0.56966145 YEC | 40.1 % |

  so a full block pays its miner and hosts three times what 0.4.1 paid (`kf + af = 3 kf` at `φ =
  2 × OUTFLOW_FEE_PERMILLE`); the rest goes to the reserve. In a window of honest full blocks with
  no withdrawals the excess is 1,152 × 113,932,291 = 131,249,999,232 zatoshi (1,312.5 YEC, half of
  `K`) counted to `G`; withdrawals beyond the other half of `K` in that window queue. (0.4's window
  counter would have paid full blocks in full in the window's first 154 blocks, part of the 155th
  and nothing after, at permille 250.) The binding load doubles with each doubling of the cap (1,162 at `2 ×
  RATCHET_C0`, 37,202 at `RATCHET_CMAX`). Capacity is unchanged: a transfer whose fee income goes
  to the reserve is valid and applied; only who receives its fee changes. Step 1.7 calibrates
  `OUTFLOW_FEE_PERMILLE` under the fee constraint of §13.3.1.
- **Queue.** A queued withdrawal is valid; its outputs are locked. At the start of each block
  (not paused, not frozen), after the window's totals are reset if the block starts a new
  window, entries are served in queue order while the head fits `G + a ≤ K`; a served entry
  counts to `G` and its outputs then mature (`M` unpaused blocks from the serving block, `M` read
  at the serving block, "Maturity" above). Serving
  does not change `B`: the entry was debited when it was applied (SPEC-96, model B-1). Since
  every entry has `a ≤ K`, the head is served at the latest at the start of the next window.
  Pool-funded vault payouts are exempt up to their collateral (R-16).
- **Honest exit delay under the fee rule (informative; SPEC-170).** An honest withdrawal applied
  with `n` queue entries before it has spendable outputs within `OUTFLOW_WINDOW × (n + 1) + 2 ×
  EXIT_MATURITY` unpaused blocks of its application (3,456 at `n = 0`), plus every paused block
  between; miners can renew pauses (§13.3.7). This bound is the models' `HonestDelayBounded`
  (`FeeQueue`, both checkers, under the 0.4.2 and the 0.4.3 trigger; Original, the Ycash
  developers, 2026), and it holds under both. What the fee rule adds is queueing: since the excess
  is a block's last step on `G`, it can queue a withdrawal only from a window's second block, and in
  block `j ≥ 1` of a window only one above `K − G_j`, `G_j` holding at most `j × af` of excess, so
  with no other outflow in the window only one above `K − j × af`, at `RATCHET_C0` above about
  **1,312.5 YEC** (a window's excess is at most `OUTFLOW_WINDOW × af` = 1,312.49999232 YEC, half of
  `K`); such a withdrawal waits at most `OUTFLOW_WINDOW − 1` = 1,151 blocks for the next window's
  first unpaused block, and each entry ahead adds at most one window (1,152). At the serving block
  its `M` is read from the blocks before it, less the excess (SPEC-170):

  | Withdrawal | 0.4.1 | 0.4.2 | 0.4.3 |
  |---|---:|---:|---:|
  | queued by the excess, the trailing outflow less the excess at or below the trigger | not queued: 1,152 | 1,151 + 2,304 = **3,455** | 1,151 + 1,152 = **2,303** |
  | not queued, under sustained fee load alone | 1,152 | 2,304 | 1,152 |
  | queued by the excess, the trailing withdrawals themselves above the trigger | not queued: 2,304 | 3,455 | 3,455 |

  (unpaused blocks from the withdrawal's block to its spendable outputs). The last row's doubling
  is the withdrawal load's, as before 0.4.2, not the fee rule's. The 0.4.1 and 0.4.2 columns and
  the bound are the models' (`docs/findings.md`, re-check at 0.4.2, item 1); the 0.4.3 column is
  derived here from the rules of this section and is not model-checked (listed for the models team).
- **Bound (SPEC-101, SPEC-128, SPEC-148; models O-2, O-3, O-4).** Between a break of both proof
  systems at height `a` and a freeze by a transaction of the block at height `E`, a forger
  extracts at most

  ```
  Σ_{w ∈ W(a, E+1)} Ks(w)  +  Σ_{w ∈ W(a, E_m)} (K(w) − Ks(w))  +  Σ_{w ∈ W(a, E_m)} Kf(w)
                           +  BOUNTY_AT_CLAIM · [the funded note fired]
  ```

  where `W(x, y)` is the set of windows that `[x, y)` touches (empty if `y ≤ x`), `K(w)`,
  `Ks(w)` and `Kf(w)` are each window's own limits (read at its first height), `E_m = min(E + 1,
  E'' + 1)` with `E''` the last creation height whose maturity ends at or before `E` (no such
  height: `E_m = a`). The fee term counts fee income: it matures and is voided like a withdrawal,
  and the pool pays at most `Kf` of it a window (since 0.4.1 at most `kf` a block, and
  `OUTFLOW_WINDOW × kf ≤ Kf`; version 0.3.4 wrote `φ · max(0, E_m − a)` with
  `φ` "the fee income per block", which no rule bounded; with `φ` defined as the most fee income
  one block can pay out, `N_b × (8 × BASE_FEE + LEAF_PROOF_FEE)` with `N_b` the most transfers a
  block can apply, that form is a valid bound, but it is not small, which is finding O-4). So
  per window touched a forger extracts at most `K + Kf`. The block `E` counts because frozen mode takes
  effect at the freezing transaction: the transactions before it in block `E` stand, an output
  whose maturity ends at `E` is spent in block `E`, and the funded note's exempt withdrawal
  (SPEC-107) is paid in the freezing transaction itself. (Versions 0.3.1 to 0.3.3 summed over
  `[a, E)` with `E_m = min(E, E')`, `E'` the last creation height whose maturity ends before `E`, and omitted the
  exempt withdrawal; when the freezing block is the first of a window the form missed a whole
  `Ks`, and in the freezing block of the break it gave 0 against `Ks + BOUNTY_AT_CLAIM`
  extracted; model finding O-3, `safety.json` kind `extraction-trace`, both traces attaining the
  0.3.4 bound exactly.) Since `K` and `Ks` are read per window, the bound is a sum per window;
  the 0.3 form with one `K` and `Ks` (those of the break window) is smaller under a rising cap
  and does not hold (`safety.json`, kind `extraction-bound`, field `single_window_k_bound`;
  field `bound_0_3_3` gives the 0.3.3 form, `bound_0_3_4` the 0.3.4 form with `φ`). The models
  check it with fee income (`yugen-models` `fees`: under 0.3.4's rule the stated bound holds but
  a forger takes 3 units in one window against `K = 2` (4 in the replay of `fee-outflow-trace`,
  which adds a fee-only transfer); under the fee budget, checked at `Kf =
  K/2`, extraction stays within `Σ Ks + Σ (K − Ks) + Σ Kf` and within `K + Kf` a window, 20,456
  states in both checkers; at `Kf = K` the window's `K + Kf` is attained, and with the budget per
  block of 0.4.1 the bound holds unchanged, 302,820 states in both checkers; `safety.json` kind `fee-outflow-trace` replays the trace under both
  rules). Released exit claims
  are inside it because they are withdrawals (O-1). Window starts cannot be gamed: `K` depends
  on the height alone (and stops at a freeze), not on `B`, so deposits placed around a window
  start change neither `K` nor `Ks` (deposits can keep `M` from doubling, which only shortens
  maturity back to `M`, the value the bound uses). Model-checked in `outflow/fixed`.

#### 13.3.6 Value-cap ratchet (SPEC-46; S-7)

With `h' = min(h, h_f)` where `h_f` is the height frozen mode was entered (no `h_f`: `h' = h`),
`q = (h' − h_act) div RATCHET_P`, `r = (h' − h_act) mod RATCHET_P`, `X = RATCHET_C0 × 2^q`:

```
cap(h) = RATCHET_C0                                      if h' ≤ h_act
       = RATCHET_CMAX                                     if X ≥ RATCHET_CMAX
       = min(RATCHET_CMAX, X + floor(X × r / RATCHET_P))   otherwise
```

in integers of at least 128 bits. It equals `RATCHET_C0 × 2^k` at `h_act + k·RATCHET_P`, is
linear in between, rises by at most `ceil(cap / RATCHET_P) + 1` per block (no step to squat),
and stops rising for good when frozen mode is entered. A block in which `B` exceeds `cap(h)`
after a deposit is invalid; withdrawals are never refused by the ratchet. `B` includes the
funded note's `CANARY_VALUE` (SPEC-127), so honest deposits may reach `cap(h) − CANARY_VALUE`
while the note is unspent.

#### 13.3.7 Miner-signalled pause (SPEC-47; R-8, S-2, P-1)

A coinbase may carry a halt tag. At height `h`, with `n` tags among the last
`HALT_SIGNAL_WINDOW` coinbases (this block's included) and `n ≥ HALT_SIGNAL_NEED`: if the pool
is paused at `h`, the pause is renewed, `end = h + PAUSE_BLOCKS`; otherwise, if
`h ≥ cool_end`, a pause starts with the same `end`. In both cases `cool_end = end +
PAUSE_COOLDOWN`. The pool is paused at `h` when `h < end`.

**Canary pause (SPEC-85).** A single-system canary claim accepted in a block at height `h`
(§13.2.1), unless it freezes the pool (the other system's break stands, SPEC-102), sets `end = max(end, h + PAUSE_BLOCKS + 1)`,
whatever the cool-down, and **leaves `cool_end` unchanged** (SPEC-157, model finding P-2); the
rest of block `h` is validated as paused. It is an ordinary pause from then on: miners may renew
it (a renewal sets `cool_end = end + PAUSE_COOLDOWN` as above), it voids nothing, and it ends
unless renewed. The cool-down therefore follows only pauses the miners started or renewed, as
before canaries existed. *Why (P-2):* version 0.4 set `cool_end = end + PAUSE_COOLDOWN` at a
canary pause, so the holder of a precomputed single-system claim (§13.2.1) chose, by firing it, a
stretch of `PAUSE_COOLDOWN` = 1,152 blocks, starting 1,153 blocks after it fired, in which the
miners' signal could not start a pause whatever they then saw (a drain by a forger who claims no
canary, §13.3.10, is what the signal is for); miners could avoid it only by renewing the canary
pause before it ended, without knowing whether they would need to. Trace (`PAUSE_BLOCKS` 2,
`PAUSE_COOLDOWN` 2): block 0 the held system A claim, pause to 3, `cool_end` 5; block 3 the
miners signal: refused under 0.4 (`3 < 5`), a pause under 0.4.1 (`safety.json` kind
`pause-canary-trace`, with the same at the provisional values). Provenance: Original (the Ycash
developers, 2026; `yugen-models` `models/pauseswitch.py`, `tla/PauseSwitch.tla`, the fix checked
clean with and without a genuine second-system claim), unreviewed.

While paused: no deposits, transfers, bundles, proof-based withdrawals or queue service; maturity
clocks stop (a paused block does not count towards `M`); exit commits and reveals are accepted
but releases wait. A pause voids nothing, the ratchet keeps running, and a pause ends unless
renewed.

#### 13.3.8 Frozen mode (SPEC-48; S-1, S-2, Q-1)

Frozen mode is entered by the canary root, the funded canary note, a single-system claim
while the other system's break stands (§13.3.4, SPEC-102; a single-system claim alone and the
recursion canaries do not freeze) or by a release, which also names the cut-off height `Z` (a
canary sets `Z` to the canary's height minus `ANCHOR_WINDOW`). At entry:

- every output that has not matured (withdrawals, released exit claims, fee income, host
  outputs, served queue entries) is **voided**, irreversibly: it is never spendable, even if a
  later release ends frozen mode (S-2), and it becomes a frozen-mode claim of its amount in its
  creation bucket; its amount is **credited to `B`** (SPEC-97, model B-2);
- the queue is voided; each entry becomes a claim of its amount (Q-1), credited to `B` in the
  same way;
- held exit claims stay held; released ones are final. A claim released in frozen mode
  (X8) is not paid by the exit rules: it becomes a frozen-mode claim (§13.3.9, SPEC-59).

In frozen mode deposits, transfers, proof-based withdrawals and canary-root claims are invalid;
only hash-only exits (§13.1) remain, and they are settled by §13.3.9 instead of being paid.

#### 13.3.9 Frozen-mode settlement without rollback (SPEC-49; E-6, R-4, R-13)

- **Claims.** Every note in the tree whose nullifier is not in the nullifier set may claim by a
  hash-only exit reveal (any grid anchor height below the reveal's block, X4); every voided
  output and queue entry is a claim, and so is every exit claim that X8 releases in frozen
  mode. A claim's face value is the note's value or the voided amount. No nullifier is ever
  removed (no rollback): a note spent after `Z` is not a claim, its outputs are.
- **Buckets.** A claim's creation height is, for an exit, the height of the block that
  appended the note's tree position `pos` (the node keeps the first position of each block);
  for a voided output or queue entry, the height that created it. Its bucket is the creation
  height if below `Z`, else `Z` (the junior bucket). The anchor of a reveal does not affect
  the bucket (SPEC-59).
- **Rounds.** Round 1 holds the claims that are released (exits) or voided within
  `FROZEN_CLAIM_WINDOW` blocks of the freeze; round 2 the claims released in the following
  `FROZEN_LATE_WINDOW` blocks. An exit claim still held when the late window ends is not paid.
- **Payment.** With `B_f` the pool balance at the freeze, after the voiding credit (§13.3.2): for round 1 and then round 2, buckets
  in increasing order; a bucket whose total `V` is at most the remaining balance `R` is paid in
  full (`R −= V`); otherwise each claim of it is paid `floor(value × R / V)` and nothing more is
  paid to anyone (`R = 0`; the remainder stays in the pool). Round 1 is paid at the end of the
  claim window, round 2 at the end of the late window. No claim is paid above its face value.
- **Bounty (SPEC-105, SPEC-129, SPEC-131).** Last, at the end of the late window: with `Bc`
  the sum of the unpaid bounty claims (§13.3.4), `O = max(0, V + CANARY_VALUE × u − B_f)` the
  measured over-claim (`V` the total face value of every claim of both rounds, `u = 1` while
  the funded canary note is unspent, else 0; §13.3.4), and `A` the bounty sources (the
  canary-root bounty output's unspent value, then the free part of the canary reserve, then
  `R`), the amount

  ```
  max( 0,  min(Bc, A) − BOUNTY_NET_LAMBDA × O )
  ```

  is paid to the bounty claims in firing order, each in full until the amount runs out, taken
  from the sources in that order: capped by the sources first, then netted. Version 0.3
  netted `O` once (`λ = 1`) and paid from `R` only; then a finder who stole `T` before firing
  kept `T + now` plus the deferred part less `T`, and the guaranteed part was only the bounty
  output (finding I-1). Versions 0.3.1 to 0.3.3 paid `min(max(0, Bc − λ × O), A)`, netting
  first, so once the sources held less than `Bc` a theft of up to `(Bc − A) / λ` cost the
  finder nothing (finding I-2, §13.3.4).

#### 13.3.10 What these rules give

The models check, at their bounds: conservation of transparent plus pool value and a
non-negative pool balance across reorganisations, with queue service, voiding and released exit
claims (B-1, B-2, O-1); the exact state, `G`, `I` and the window included, restored by every
disconnect (B-3); every queue entry servable (B-4); no nullifier un-spent by a disconnect; host
payouts within fees; no pool activity after a canary in the same block; a signal never voids;
honest value never locked forever by a pause; no forged transfer once canaries show both leaf
systems broken (K-1); extraction within the per-window S-5 bound, the freezing block and the
exempt withdrawal included (O-2, O-3); firing the funded note alone costs the honest holders
nothing (K-2); every honest exit paid
before the late window ends, whoever commits under a public tag (X-4); a leaf transfer and a
recursion claim always includable (W-1, W-2); firing at once better than stealing first within
the bounty's reach, with the bounty capped by its sources before it is netted (I-1, I-2), and
over every horizon of `N` windows inside the region R1 to R3 (I-3); no claimant paid above face value; every honest claim paid in full
when the pool is solvent; every miner paid its block's fee budget, whatever another block holds
(O-5's fix, 0.4.1), and since 0.4.2 up to `af` more while the gross cap has room (SPEC-167); a
canary claim held from before a network upgrade never accepted after it (R-1's fix, 0.4.2); every
honest withdrawal spendable within `OUTFLOW_WINDOW × (n + 1) + 2 × EXIT_MATURITY` unpaused blocks
with `n` entries ahead, and the fee excess no longer doubling maturity (M-1's fix, 0.4.3); a miners' signal never refused by a cool-down that only a canary pause set
(P-2's fix, 0.4.1). What they do not give (stated in 0.4, §18.1, and corrected in 0.4.1, SPEC-161,
model finding O-6): the outflow cap, the fee budget and the ratchet limit the **rate** at which
value can leave the pool (`K + Kf` a window: withdrawals and, since 0.4.2, the fee excess within
`K`, the base fee income within `Kf`, §13.3.5; `1.25 K` at the provisional values, unchanged by
SPEC-167), not the total; a forger who has broken both proof
systems, or found a collision of the binding set, and claims no canary can drain the whole pool
at that rate until people notice and miners pause it or a release freezes it. (Version 0.4 wrote
"`K` a window"; since SPEC-148 fee income is outside `G` and bounded by `Kf`, and the models attain
`K + Kf`: `yugen-models` `fees`, attainment configuration, 8 units over two windows at `K = Kf = 2`.) Nothing here detects such a forger. `yugen-ref` (`block.rs`, `safety.rs`) and `vectors/bundle_rules.json`
(kind `block-sequence`) and `vectors/safety.json` fix each of these rules.

#### 13.3.11 The bundle-only halt (SPEC-87)

The halt is a consensus state, off at activation. It is turned on by an accepted recursion
canary claim (§13.2.2), from that transaction, or by a release that names a height; only a
release turns it off. While it is on, a transaction that carries a bundle is invalid; leaf
transfers, canary claims, queue service, exit commits and reveals are unaffected, and so are
the weight rules of §16.2 (the reserve stays, so a release that ends the halt changes no
limit). Bundles mined earlier in the block that turns it on stand. The state is part of the
undo data (§13.3.2). The halt voids nothing and moves no value; the pool keeps running at the
capacity of leaf transfers.

#### 13.3.12 The coinbase record run (SPEC-204)

Since 0.5.0, in a block after activation:

- **Rule CB-0 (since 0.5.1, SPEC-211).** The record run of §13.3.3 has at most `RECORD_RUN_MAX`
  (5,460) entries; a block whose run is longer is invalid (`RecordsTooMany`). 5,460 is the number of
  records of one full tree (1,365 record nodes of 4 records), so every single bundle can be mined
  whatever its records; the rule can bind only when the bundles of one block together pay more
  distinct scripts, and an assembler then leaves a bundle out. It bounds the run's outputs at 240,240
  bytes and its consensus sigops at 5,460 of Ycash's 20,000 a block, whatever the proofs' sizes.
- **Rule CB-1.** Let the record run of §13.3.3 have `r` entries. The coinbase's transparent outputs
  number at least `r`, and its **last `r` transparent outputs** are exactly the run, in first-paid
  order: output `i` of those `r` has the script `s_i` byte for byte and the value `v_{s_i}` exactly.
  With `r = 0` the rule asks nothing.
- **The head is free.** Outputs before the run (the miner, the YDF fund output, a pool fee, a
  Yellowback output, any other) are not read by this rule; their count, order, scripts and values
  are the miner's and the existing coinbase rules'. A Sapling miner output (`getcoinbasetemplatefor`)
  sits beside them unchanged.
- **Identity.** A record output is never merged with a head output: a prover whose script equals the
  miner's, the YDF script, a pool-fee script or a Yellowback quote tag's payee script gets its run
  output in the run and the head output in the head, two outputs with the same script. A head output
  never counts toward the run. One script is one run output, however many records and bundles pay it.
- **Nothing in the `scriptSig`.** Consensus reads no marker, layout byte or field from the coinbase
  `scriptSig` for this rule; the run is found by position and computed values alone. The `scriptSig`
  keeps its existing rules (the height push, 2 to 100 bytes) and its existing users, among them
  Yellowback's quote tag (36 bytes, v1; 50 bytes, v2), which this rule never reads.
- **Value.** The coinbase total is bounded as before (subsidy, fees and the includer's Yugen fee
  income); the run is paid out of `p` (§13.3.3), and the miner's part of `p` is what is left.
- **Errors.** A run above the cap: `RecordsTooMany`, checked first; fewer than `r` transparent outputs: `RecordsMissing`; output `i` of the run with another
  script or value (a zero-value output in the tail, an output after the run, a run out of order, a
  script paid twice): `RecordOutput(i)`. Node lines name them `bad-cb-records`.

**Informative: the pool fee is not consensus (SPEC-204).** The pool fee is a template field and its own
coinbase line in the free head, outside consensus. A consensus marker cannot prove a fee: in pooled
mining the "miner" output is the pool's own address, so a pool could declare no fee and pay itself
there (referee revision 5, G1). The template calls carry the fee explicitly (Appendix B); a miner on a
direct-payout job checks its own output; explorers label a pool fee "declared".

`coinbase.json` (since 0.5.0) fixes the rule: the run of two bundles whose records name the tag payee
(= the miner), the YDF script, the pool-fee script and a prover paid in both bundles; coinbases with a
v2 quote tag in the `scriptSig`, a YDF output, a pool-fee line and the run accepted; heads in any order,
with extra outputs or none, or with a Sapling miner, accepted; refused: a record merged into the miner
output, a missing, reordered, short or over-paid record, an output after the run, a zero-value record
output, one script paid in two outputs, too few outputs; and an unclaimed tree with no run. Since 0.5.1:
`a-record-per-proof-slot-order` (first-paid order over the slots of each node, a merge before its
children) and kind `run-cap` (a run of 5,460 entries accepted, of 5,461 refused).

## 14. Test vectors

Every file is JSON: `{"construction", "spec_section", "spec_version", "vectors": [...]}`, with
`spec_version` the version that last changed the file's content (SPEC-126). **0.4 changes the
encodings and digests of every file but two**: `"0.4"` for 22 files (`statement_t1b.json` new);
`falcon_coverage.json` keeps `"0.3.2"`, byte for byte as committed (the coverage set's digests are
of 32-byte test strings, which F1 to F5 do not depend on). `safety.json` kept `"0.3.4"` in the
first 0.4 text and moves to `"0.4"` with the review's fee outflow (SPEC-148: the extraction bound
changes, and `fee-outflow`, `fee-outflow-window` and `fee-outflow-trace` are new), so 23 files are
at `"0.4"`. The review's fixes (SPEC-146 to SPEC-155) add vectors to `statement.json`,
`statement_t1b.json`, `prechecks.json`, `transfer.json`, `bundle.json`, `package.json`,
`host_index.json`, `keys.json` and `hash.json` and change none that was there except the
scheme-`0x02` key-path entries of `keys.json` (the group in the path), the `falcon-seed-s` entry
of `hash.json` (its body length) and the extraction bounds of `safety.json`. **0.4.1 changes two
files, both to `"0.4.1"`**: `safety.json` (the `fee-outflow` and `fee-outflow-window` vectors
restated for the budget per block, the extraction bounds and fee terms at `OUTFLOW_FEE_PERMILLE` =
250; appended `fee-budget`, a third `fee-outflow-trace`, `fee-budget-trace` and
`pause-canary-trace`) and `anchor.json` (its twelve vectors unchanged and in place; appended
`forgery-window`, `forgery-window-trace` and `wallet-dropped`). The other 22 files are byte for
byte as at 0.4. **0.4.2 changes the same two files, both to `"0.4.2"`**: `safety.json` (210 → 236
vectors: the fee-outflow kinds restated in place for SPEC-167, 26 appended) and `anchor.json` (24 →
30: the five `wallet-dropped` vectors gain `resubmit` and the `on-chain` vector its committed hash,
six appended). The other 22 files are byte for byte as at 0.4.1 (and so as at 0.4).
Byte strings are lowercase hex; 64-bit and larger integers are decimal strings. The files are
generated by `cargo run --release --bin yugen-vectors -- ../vectors` in `yugen-ref` and are
compared byte for byte by its test suite.

| File | Sections | Contents |
|---|---|---|
| `hash.json` | 3 | one or more vectors for every registry identifier with its output length (tree-node entries at levels 1, 20 and 32, with their bodies); the retired 0.3 node call (`node-0.3-retired`); for every 48-byte fixed identifier its output and that output's 32-byte prefix, which is not the call (`binding-48`); since the review the `transport-kem` identifier (`0x93`) and `falcon-seed-s` at its 42-byte body |
| `keys.json` | 4 | seeds to account keys; per-address keys for the three kinds; ML-KEM-1024 key pairs; the seed-entropy rule (`seed-entropy`); the scheme-`0x02` Falcon seed (`falcon-seed-scheme`), at groups 0, 1 and `0x01020304` since the review (SPEC-150) |
| `auth.json` | 4.4, 5.1, 19 | `falcon_seed` to `pk`; `sig_d`, `auth_d`; three scheme-`0x02` entries (1,793-byte key, `sig-1024`) |
| `note.json` | 5 | commitment, nullifier, `rho_j`, both `rcm` derivations, dummy nullifiers |
| `tree.json` | 6 | under T1: empty roots, leaf and node hashes, roots and paths of ten trees; under T1b (`t1b-*`): the same over the same commitments |
| `transfer.json` | 7 | ten transfers (the shapes below) with encoding, context (with the anchor block hash), transfer hash, digest; three canary claims whose hash covers zero bytes for the block hash (`canary-transfer-hash`); the transfer hash with byte 32 or byte 47 altered and the different `m` it gives (`transfer-hash-binds-48`, SPEC-146); decoding rejections, among them `scheme-2-flag-before-enabled` and `commitments-at-32-bytes` |
| `tags.json` | 7.5, 7.6 | outgoing tags and records, incoming tags (keyed on `n_j` since 0.4.5) and amounts, filler |
| `anchor.json` | 8 | valid anchors, slots, expiry and the wallet rule at twelve heights, eight of them below or at the activation height (no valid anchor); since 0.4.1 the forging miner's window in honest blocks (`forgery-window`, SPEC-160, model A-1: 95 and 194 at the specification's values) with the models' trace (`forgery-window-trace`), and the wallet's dropped rule (`wallet-dropped`, SPEC-159, model A-2: the replaced anchor block with a mempool that still holds the transfer; field `dropped_by_mempool_reading` what a wallet reading the mempool would conclude); since 0.4.2 every `wallet-dropped` vector has `resubmit` (SPEC-165, model A-3), the `on-chain` vector carries the committed block hash at the anchor height (V-3: a transfer is on a chain only with its anchor block), two vectors for A-3's case (valid for the next block, in no mempool: `dropped` false, `dropped_by_mempool_reading` true, `resubmit` true), and `wallet-remake` (SPEC-165: re-make only when every version made for the payment is dropped; `remake_if_any_dropped` the reading 0.4.1's text allowed); since 0.4.3 `wallet-remake-transfers` (SPEC-173, model A-4: a payment carried by two transfers, each version tagged with its `nf_1`; `remake` lists the transfers to make again, judged transfer by transfer; `remake_payment_reading` the reading 0.4.2's text allowed across the payment) |
| `request.json` | 9 | request key, bytes, text, payment derivation; a second payment with an unrelated tag (0.4.4); `n_j` of each payment (0.4.5) |
| `package.json` | 10, 17.7 | coins, package bytes, package hash; encapsulation-key rejections; the hybrid transport key (`transport-key`, `transport-key-reject`, SPEC-151) |
| `statement.json` | 11 | public inputs and witness of valid instances and of single-field violations, with the expected result (`ok` or a constraint label) and, for some, the fields `layer` and `encodable_siblings` (below); under T1. Since the review (SPEC-146), 32 negatives `*-byte-32` and `*-byte-47`: P1, each P3, P9, each `rho_i`, each `onkc_j`, a path sibling at levels 1 and 20 of each spend, a registry sibling at levels 1 and 40 of each spend, each altered in byte 32 and in byte 47 |
| `statement_t1b.json` | 6, 11 | the ten shapes proven against the T1b root of the same leaves (40-sibling paths), and the T1b membership negatives, among them a T1 path against the T1b root and T1b paths against the T1 root; since the review, P1 and a sibling at levels 1, 20 and 40 of each spend altered in byte 32 and in byte 47 (14 vectors, SPEC-146) |
| `prechecks.json` | 11.1.1 | public-input prechecks: statement vectors with the transfer's scheme and the consensus mode of each scheme, whether C1 to C11 hold, and the verdict (`accept`, `P8`, `C0`); eight entries for a release that enables scheme `0x02` (SPEC-150) |
| `falcon.json` | 11.4 | accepted and rejected `(pk, m, signature)` with the hash-to-point output |
| `falcon_coverage.json` | 11.4 | valid signatures chosen for boundary values of `h`, `c`, the draws, `s1`, `s2` and `k`, with `c`, `s1`, `k`, the norm and the targets each hits; a summary of the coverage reached |
| `address.json` | 12 | full address, short address, text, locator, record key, record, bucket |
| `exit.json` | 13.1 | reveal fields, commitment, tag, the three messages |
| `exit_rules.json` | 13.1.1 to 13.1.3 | node-rule sequences (commit, refresh, reveal, release) with the outcome of each step, including the negative cases of SPEC-55 to SPEC-58 |
| `registry.json` | 13.1.4 | exit tags, registry roots, non-membership witnesses |
| `canary.json` | 13.2 | the canary constants |
| `safety.json` | 13.3 | ratchet values, `K` and `Ks` per window, outflow classification, maturity, a pause history, canary pauses, since 0.5.0 the provers' pay (kind `host-fees`; since 0.5.1 per proof, HF-1 to HF-10; 0.4.9's host-fee entries and ranges are gone), and before it host-fee entries and ranges, bounty entitlements and shares, frozen-mode settlements; since 0.3.4 the extraction bound over `W(a, E+1)` (field `bound_0_3_3` the old form), and, appended after the 0.3.3 vectors, the traces of the models' findings under the 0.3.3 rule and the fixed rule (`funded-note-firing` for K-2, `extraction-trace` for O-3, `bounty-netting-trace` and a `settlement` for I-2), `over-claim` and `canary-value-masking` (SPEC-131), and `incentive-region` (I-3); since 0.4's review the extraction bound with the fee term (`bound`; `bound_0_3_4` the form with `φ`, `fee_term` the sum of `Kf`), and `fee-outflow`, `fee-outflow-window` and `fee-outflow-trace` (SPEC-148, model O-4); since 0.4.1 `fee-outflow` and `fee-outflow-window` with the budget per block (`kf_block`; the window vectors at 4,345, 581, 582, 72 and 73 transfers a block, with fields `_0_4` giving what 0.4's window counter paid), `fee-budget` (`kf` and the binding load at three caps), a `fee-outflow-trace` under the budget per block (rule `"0.4.1"`; the two earlier traces unchanged, under the rules they name), `fee-budget-trace` (O-5, under 0.4 and 0.4.1, in the models' units and at the provisional values) and `pause-canary-trace` (P-2, likewise); since 0.4.2 `fee-outflow` with the fee excess (`af_block`, `g_before`, `base`, `excess`, `g_after`; the six earlier vectors restated in place at `G` = 0, four appended: the excess at `af`, limited by the gross cap's room, with `G` full, and within `af`), `fee-outflow-window` with `excess_in_window` (fields `_0_4_1` give 0.4.1's rule), `fee-budget` with `af_block` and the load paid in full with the excess, `fee-fill` (miner pay at 10, 50 and 100 % of §16.2's capacity under 0.4.2 and 0.4.1), `fee-excess-trace` (SPEC-167's cost in the models' units: the excess fills `G` and a later withdrawal queues, under 0.4.2 and 0.4.1), `canary-release-trace` (SPEC-163, model R-1: the models' two traces, a held claim with an anchor at the upgrade, the provisional values and an upgrade that clears no record, each under rule `"0.4.2"`, `"release-rule-not-followed"` and `"anchor-height-floor"`; heights counted from activation as 0, the second `BRANCH_ID` a hypothetical example, `0x59474e31`; since 0.4.3 the `"anchor-height-floor"` traces keep the identifier, the floor alone, SPEC-174, model V-4, and held claims pause or freeze under them), a `system-canaries` vector of a cleared system claimed again (the re-arm), and `canary-reserve-rearm` (SPEC-164); since 0.4.3 `maturity-trigger` (SPEC-170, SPEC-171, models M-1 and M-2: per trace the blocks as runs `[from, to, counted, excess, debited]`, `b0`, and per output its height, how it was created, `B` at the start of its block, the trigger outflow and `M`, with the 0.4.2 reading (`_0_4_2`, the excess included) and the own-block reading (`_own_block`) beside them, and for a served entry the reading at its queueing (`_if_created_when_queued`); traces: the output's own block and the block before, a queued entry served in a later window, a window of full blocks, the models' M-1 trace in units). The `bounty-netting-trace` and `incentive-region` vectors leave the funded note out of the remainder `R` (their pool holds no note): their verdicts stand under 0.3.4's rules, their payoff figures are those of a pool without the note (model finding V-1) |
| `bundle.json` | 15, 16.1, 13.2.2 | bundles (anchor entries of 129 bytes with the block hash) with their encoding, per-transfer hash, public-input bytes and leaf digest, node digests and proof counts, `bstmt`, proof hashes and deposit digests; statements that MUST differ from a base statement (`statement-differs`); decoding rejections; since 0.4.9 the tree shape 4/4/5 (`tree-shape`: the full tree, a sixth level, a merge of 5 and a sub-bundle of 5; until 0.4.8 `tree-limits`); fees; recursion canary statements; since the review `leaf-binding` (`pi`, `lpi`, `E_A`'s 372-byte input and its output, `E_B`'s 44 words, for one leaf and with byte 32 or 47 of P1, `cm_1`, `cm_2`, P9 altered) and `anchor-below-activation` (a table slot that resolves only below the activation height, refused at B2) (S7); since 0.5.0 records on claimed merges and every payout template (`records-every-template`, `claimed-merge-over-unclaimed-subs`, `same-script-on-sub-and-merge`), `merge-claimed` and `root-claimed` among the differing statements, and the record rejections (`share-not-zero`, `merge-share-not-zero`, `script-of-24-bytes`, template mismatches, `merge-of-one-with-record`); since 0.5.1 a record list on every record node (`tree` gives `records`, `nodes_preorder` the four record `cells` and `attr`), `a-record-per-proof` and `one-internal-slot-claimed`, the differing statements `one-slot-another-script`, `one-slot-unclaimed`, `a-and-top-exchanged`, `internal-record-on-the-merge`, and the rejections `record-at-0.5.0-layout`, `three-inputs-three-records`, `two-inputs-four-records`, `one-slot-not-a-template` (the `share` rejections are gone with the field), the payee table of each bundle (`payees`) and its rejections (`payee-index-beyond-the-table`, `payee-table-not-in-first-use-order`, `payee-unused`, `payee-twice-in-the-table`, `payee-empty-script`, `payee-count-above-the-maximum`, `payee-table-missing`); since 0.5.4 (§15.1, §15.5, §7.9) every `bundle` vector gives the transparent `outputs` it creates (transfer, index, value, script) and its `anchor_height` and `expiry_height`, the VB records at the edges of their encoding (`vb-records-at-the-edges`: three outputs, one of value 0 with an empty script, a 253-byte script, a deposit with no change and two inputs), the VB rejections `output-script-length-not-canonical`, `outputs-sum-above-max-money`, `withdrawal-outputs-above-value-balance`, `deposit-input-count-not-canonical`, `deposit-script-sig-length-not-canonical`, `deposit-script-sig-truncated`, the coins a deposit in a bundle may spend (`deposit-script`), and the envelope of a bundle and of a leaf (`envelope`: the transaction's own input and output counts, Sprout or Sapling part, lock time and expiry height at a height, with the result) |
| `bundle_rules.json` | 15.6, 16.2 | rule sequences: a pool, a bundle as rule B6 sees it, and the verdict per transfer, the provers' pay (since 0.5.0: the tree with its records, `POT_b`, `U_b`, every record's `L_n`, `F_n`, `w_n`, `u_n` and pay; since 0.5.1 a record per proof with its `slot`), undo record and pool after, or the reason the bundle is invalid; block-weight cases; since 0.3.4 `leaf-size` (SPEC-132): the largest leaf transfer and single-system claims at the derived limits, one byte more in each part, the measured leaf pairs, each with `result_0_3_3` under the 0.3.3 constant; since 0.4 profile Y's leaf pairs and `result_0_3_4` under the 0.3.4 limits (SPEC-140); since 0.5.4 `zero-value-output-is-created` (an output of value 0 is created and indexed) |
| `coinbase.json` | 13.3.12 | since 0.5.0: the record run of a block (`coinbase-run`) and coinbases checked against it (`coinbase`), with a v2 Yellowback quote tag in the `scriptSig`; since 0.5.1 the run over a record per proof and the cap (`run-cap`) |
| `weight.json` | 16.2 | since 0.5.0: W5's coinbase term (`sizing`, `w5-coinbase`, `w5`); since 0.5.1 sized at 40, 2,005 and 5,460 scripts, with the record counts behind them (`record-count`) and the capacity of one bundle with the payee table (`capacity`, computed) |
| `host_index.json` | 17 | tag slots, the incoming slice, its slim layer, its `H_slim` and a holder scan of the slim layer with fetched-slot checks (`itag-slice`, 0.4.4, 0.4.5), flooding by a holder of `k` with wrong `cm` (`slot-flood`, 0.4.5), slot queries in turn and flagging (`slot-queries`, 0.4.5), the slot window's index (`slot-window`, 0.4.5), the session order (`sync-order`), fixed bucket lists (`addr-slots`), posts in their own sessions (`post-session`) and backlog waits (`backlog-delay`; all 0.4.5, SPEC-188 to SPEC-191), every answer checked with one reaction (`answer-checks`, `answer-reaction`), the wait behind a flood (`flood-wait`) and recovery by full restore (`flood-recovery`; all 0.4.6, SPEC-192 to SPEC-195), address answers checked against the pair's root (`addr-root`, `addr-answer`) and the flood's slots a round (`flood-rounds`; both 0.4.7, SPEC-196, SPEC-197), catch-up over several boundaries (`addr-catch-up`) and the cover index range (`addr-cover-range`; both 0.4.8, SPEC-199, SPEC-200), outgoing tag tables with lookups, fixed query counts per sync (`sync-queries`, 0.4.4), path records, package buckets; the DPF's PRG split (`dpf-prg`, SPEC-142) |

Witness layout in `statement.json`: `path` is the 60 siblings of 48 bytes concatenated, level 1
first (in `statement_t1b.json` the 40 T1b siblings); `reg_path` the 40 siblings of 48 bytes, level
1 first; `pk` is `enc(h)` (it can hold a non-canonical
coefficient, which is how the C8 vector is written); `sig_s2_le16` is the 512 coefficients as
two's-complement `LE16`.

Every statement vector carries every witness field. A field that is not witness in the vector's
mode (§11.2) is ignored: in mode 0 the registry fields `rk`, `reg_lo`, `reg_hi`, `reg_pos` and
`reg_path` (zero, except in `mode-0-registry-values-are-not-witness`); in mode 1 `sig_nonce`
and `sig_s2_le16` (zero, except in `auth-mode-1-without-recovery-keys`, a mode-0 instance with
P8 set to 1, whose witness has `rk` zero and `rkh` the mode-0 value: it violates C10.1 and
C11.1, and its label is C10.1, the first in the order of §11.6, SPEC-118). In `public`,
`sig_digest` is P7 (`m`).

What a statement vector tests (SPEC-66). A vector without a `layer` field tests a constraint: its
values have an encoding in every minimal witness representation, and a circuit MUST refuse it
by its constraints. The minimal representations are: `v_i`, `w_j` 64 unsigned bits; `pos_i`
40 bits (or 20 base-4 digits, or one-hot selectors: the note tree is 4-ary); `rpos_i` 40 bits,
one direction bit a level (the exit registry is binary, so it has no base-4 form, SPEC-116);
`dummy_i` one bit; `h[t]` 14
bits (the width of `enc(h)`); `s2[t]` 12 bits, two's complement or sign and 11-bit magnitude.
Two values of `layer` are used:

- `"representation"`: some value has no encoding in at least one minimal representation (for
  example `v = 2^64 + v`, `pos = 2^40 + pos`, `dummy = 2`, `s2 = 2048`, and `s2 = −2048`, which
  sign and magnitude cannot hold). A circuit whose witness cannot hold the value refuses it in
  its witness decoder, by construction, and MUST show that its decoder rejects it; a circuit
  whose witness can hold it MUST refuse it by the recorded constraint. Each such vector names
  in `encodable_siblings` vectors that are encodable in every minimal representation and sit
  at the same constraint's boundary: the in-range extremes (`v = w = 2^64 − 1`,
  `pos = 2^40 − 1` and 0, `rpos = 2^40 − 1` and 0, `s2 = ±2047`), the balance that holds only
  modulo 2^64 (`boundary-balance-wraps-mod-2^64`), and for `dummy` the flipped bit. Where no
  out-of-range value is representable (a 64-bit `v`, a 1-bit `dummy`), the siblings are the
  in-range extremes.
- `"precheck"`: the vector is refused by a public-input precheck of §11.1.1 (`auth-mode-2`,
  `same-note-spent-twice`, `same-note-spent-twice-recovery`); `prechecks.json` has the entry a
  wrapper must refuse.

Every constraint that applies in a mode has at least one negative vector in that mode (SPEC-65):
C0 to C8 in both, C9.F3 and C9.F5 in mode 0, C10.1 to C11.2 in mode 1; the test
`every_constraint_has_a_negative_vector_in_each_mode` checks it.

Transfer shapes (vector `n` uses shape `n`): 0 note + dummy to a request and change; 1 two
notes to a static address (no memo) and change; 2 the same with a memo; 3 two dummies, a
deposit; 4 note + dummy, a withdrawal; 5 dummy + note to two requests; 6 two notes in
`auth_mode = 1`; 7 two notes, fee class 3, two static outputs; 8 note + dummy, fee class 1;
9 two notes withdrawn in full, two zero-value outputs.

Constraint F2's failure branch (fewer than 512 accepted draws) has no vector: producing one
needs about 2^178 nonces. F4 has no vector of its own: it cannot fail alone (§11.4).

**Mode 1 over a registry with entries (SPEC-112).** Every valid mode-1 vector before 0.3.3
uses the range leaf `(0x00…00, 0xff…ff)` of the empty registry, which reads the same in either
byte order, and the negatives before 0.3.3 use a registry of at most one tag, so those vectors
do not fix the order of C11 (a circuit that compared little-endian passed all 42; `yugen-proof-a`
`docs/statement-layout.md` §9.4). The
thirteen vectors `recovery-registry-*`, appended at the end of `statement.json`, spend the two
notes of scenario 6 (two real spends of two addresses, exit tags `t_1`, `t_2`) to two change
outputs, in mode 1, over a registry of eight entries: four unrelated tags and, around each `t_i`,

```
lo_i = t_i with byte 0 lowered by 1 and byte 31 set to 0xff     big-endian lo_i < t_i, little-endian lo_i > t_i
hi_i = t_i with byte 0 raised by 1 and byte 31 set to 0x00      big-endian hi_i > t_i, little-endian hi_i < t_i
```

| Vector | Expect | What it holds the circuit to |
|---|---|---|
| `recovery-registry-tags-between-entries` | `ok` | both spends' range leaves are inner leaves (positions 3 and 6 of 9) whose bounds are around the tag big-endian and not little-endian; `lo_i`, `hi_i` are no byte palindromes, so `H_reg-leaf` over reversed bounds misses the root |
| `recovery-registry-tag-equals-entry-as-hi-k` | C11.k | `t_k` added to the registry; the leaf `(lo_k, t_k)` of the tree: `t_k < hi` fails by equality |
| `recovery-registry-tag-equals-entry-as-lo-k` | C11.k | the leaf `(t_k, hi_k)` of that tree: `lo < t_k` fails by equality |
| `recovery-registry-first-leaf-below-tag-k` | C11.k | the registry's first leaf `(0x00…00, e_0)`: the tag above both ends |
| `recovery-registry-last-leaf-above-tag-k` | C11.k | its last leaf `(e_7, 0xff…ff)`: the tag below both ends |
| `recovery-registry-wrong-neighbour-pair-k` | C11.k | `lo_k` replaced by the entry below it, at the true leaf's position and path: the range holds, the leaf is not in the tree |
| `recovery-registry-bounds-hold-little-endian-only-k` | C11.k | a registry with the entries `a = t_k` (byte 0 raised by 1, byte 31 set to `0x00`) and `b = t_k` (byte 0 raised by 2, byte 31 set to `0xff`), adjacent; the leaf `(a, b)` is in the tree and holds `a < t_k < b` little-endian only |

The other spend of every negative is valid against the vector's registry. A circuit that
compares little-endian accepts the `-little-endian-only-` vectors and refuses the valid one; a
circuit that hashes `lo` or `hi` reversed refuses the valid one.

`falcon_coverage.json` is generated from the `(key, message)` indices in
`vectors::FALCON_COVERAGE`; `tests/falcon_coverage_search.rs` (ignored by default) is the search
that chose them: a greedy cover of the targets over 300 keys and 8 messages each, then the
candidates with the largest `|s2|`, `|s1|`, `|k|`, norm, last accepted draw and rejected draws.

## 15. Bundles

A **bundle** is one transaction that carries many transfers under two proofs, one per proof
system, in place of two wallet proofs per transfer. The wallet proofs are verified inside the
bundle proofs (recursion) and are not block data. A leaf transfer and a bundled transfer are
the same bytes, hash, signature and wallet proofs (§7.2).

### 15.1 Encoding (SPEC-72)

The Yugen field of a bundle transaction is, in this order:

| # | Field | Bytes | Content |
|---|---|---|---|
| 1 | `bundle_version` | 1 | `0x80` (0.5.3; `0x00` before) |
| 2 | `n_anchors` | 1 | 1 to 6 |
| 3 | anchor table | 129 each | `anchor_slot(1) || anchor_root(48) || reg_root(48) || block_hash(32)`: the hash of the block at the entry's anchor height (SPEC-135) |
| 4 | tree | variable | §15.2: since 0.5.1 the payee table, then the nodes; it fixes the number `N` of transfers |
| 5 | `N` transfer records | variable | below |
| 6 | `proof_hash_A`, `proof_hash_B` | 64 | `Hvar_proof(0x01 || proof_A)`, `Hvar_proof(0x02 || proof_B)` |

A Yugen field whose first byte is `0x80` is a bundle; any other is a leaf transfer (§7.1), whose
first byte is `fee_class`, at most 3. The kind is therefore read from the first byte, which the
txid commits to, and never from the proof fields or the sidecar (0.5.3).

A transfer record is the transfer in the encoding of §7.1 (232 bytes when it has no value
balance and no package), then, iff flag `VB` is set, `vout`, then, iff `value_balance < 0`,
`vin` (the **VB record**; exact since 0.5.4):

```
record     = transfer || vout || vin                         vout iff flag VB; vin iff value_balance < 0
vout       = compact(n_out) || output_1 || … || output_n_out         the consensus serialization of an output vector
output     = LE64(value) || compact(script_len) || script
vin        = compact(n_in) || input_1 || … || input_n_in
input      = txid(32) || LE32(index) || compact(sig_len) || script_sig
```

- `transfer` is read with the length its flags imply (§7.1; the flags are its bytes 2 and 3) and
  decoded by §7.1, whose rejections are `Transfer(…)`. Flag `VB` is set exactly when
  `value_balance ≠ 0` (§7.1), so a record has one of three forms: **no VB** (`transfer` alone), a
  **withdrawal** (`value_balance > 0`: `transfer || vout`) and a **deposit** (`value_balance < 0`:
  `transfer || vout || vin`). A transfer without `VB` has no `vout`, even an empty one.
- `compact(n)` is Ycash's compact size: one byte `n` for `n ≤ 252`, else `0xfd || LE16(n)`,
  `0xfe || LE32(n)` or `0xff || LE64(n)`, **in its shortest form only**; a longer form is refused
  (`Vout` in `vout`, `Vin` in `vin`). No count or length has a bound of its own: one that runs past
  the end of the field is `Truncated`. A decoder MUST NOT size anything from a count before the
  bytes are read.
- **Output values.** `value` is an unsigned 64-bit integer. After each `value` is read, before its
  `script_len`, `value > MAX_MONEY` or the sum of the transfer's values so far `> MAX_MONEY` is
  `Vout`. A value of 0 is an output (it is created and has its index, §15.5). `script` is any
  bytes: no template and no length rule applies at decoding (an output script is what a Ycash
  transaction output may be).
- **Withdrawal.** After `vout`, the sum of its values MUST equal `value_balance` exactly
  (`WithdrawalSum`), so `n_out ≥ 1`. A withdrawal has no `vin`.
- **Deposit.** `vout` holds the deposit's change and MAY be empty (`n_out = 0`, the one byte
  `0x00`). `n_in = 0` is `Vin`. An outpoint `txid || LE32(index)` equal to an earlier outpoint of the
  same record is `Vin`, checked when its 36 bytes are read, before its `sig_len`. `script_sig` is any
  bytes at decoding; §15.5 and rule B6 verify it. An outpoint that another record of the bundle also
  spends is not a decoding error: rule B6 skips the later record (S2) if the earlier one was
  applied, and applies it otherwise.
- **Value rules beyond decoding.** A withdrawal's outputs are bound by `tout_hash` (§7.3). A
  deposit balances at rule B6 (§15.5): the values of the coins its inputs spend sum to exactly
  `vb_in` plus the sum of its `vout`, in integers of at least 128 bits (no overflow, no
  `MAX_MONEY` test on either side: both sides are sums of values each at most `MAX_MONEY`, and an
  input sum above `MAX_MONEY` cannot occur on a chain whose supply is below it). Nothing of a
  record's transparent value is a fee or reaches the miner.
- **Order of errors.** A decoder reads the fields in the order above and refuses at the first
  failure, with the error names of `bundle.json` (`Truncated`, `Vout`, `Vin`, `WithdrawalSum`);
  two decoders agree on the error, not only on the refusal.

Rule B1. A decoder MUST reject:

- another version; `n_anchors` outside 1 to 6; a tree that §15.2 rejects;
- an anchor table that is not in ascending anchor height, checked on the slots alone: for
  consecutive entries `(slot_{i+1} − slot_i) mod 256` is 1 to 5, and
  `(slot_last − slot_first) mod 256 ≤ 5` (valid anchor heights are at most 6 consecutive grid
  points, §8.1);
- transfers of more than one signature scheme (flag `SCHEME2` set in some and not all): a bundle
  is single-scheme (SPEC-139; unreachable while the flag is refused);
- a transfer that §7.1 rejects; a transfer with flag `CANARY`, `CANARY_A` or `CANARY_B`; a
  transfer one of whose nullifiers is `nf*` (§13.2): canary claims and the spend of the funded
  note are leaf transactions (SPEC-79);
- a transfer whose `anchor_slot` is not in the table; a table entry that no transfer uses;
- a VB record that the rules above refuse: a compact size that is not in its shortest form; an
  output value, or a sum of one transfer's output values, above `MAX_MONEY`; a withdrawal
  (`value_balance > 0`) whose output values do not sum to exactly `value_balance`; a deposit with
  no input or with one outpoint twice;
- a length that is not exactly the one these fields imply.

**The envelope (0.5.4).** The transaction that holds a bundle has **no transparent input and no
transparent output of its own**: its transparent inputs and outputs are exactly those of its VB
records (§15.5), and a bundle without a VB record moves no transparent value. It has no Sprout or
Sapling part (as every Yugen transaction), its **lock time is 0**, and its **expiry height is
`h_a + ANCHOR_WINDOW`**, the same rule as for a leaf (§7.9 rule 1a), with `h_a` the **bundle's
anchor height**: the height that the slot of the first anchor table entry resolves to at the
block's height (§8.2). The first entry is the lowest (rule B1 orders the table), so `h_a +
ANCHOR_WINDOW` is the last height at which every entry resolves: the expiry height is the last
height at which the bundle can be valid, it is the same at every height at which the bundle can be
mined, and a node computes it from the field alone. The transaction carries no proof bytes: its two
proofs are block data beside it, committed by `proof_hash_A` and `proof_hash_B`. Rule B1a (§15.6)
checks the envelope; the error names are those of `bundle.json` kind `envelope` (`Transparent`,
`Shielded`, `LockTime`, `Expiry`, checked in that order, and `Anchor` when the first entry resolves
at no height, which rule B2 refuses in any case).

**No relay can change a bundle's transaction identifier (0.5.4).** A bundle transaction carries no
signature over itself, so every byte the identifier commits to is fixed by something a relay cannot
forge:

| Bytes | Fixed by |
|---|---|
| version, version group, lock time, expiry height; no transparent part, no Sprout or Sapling part (the Sapling value balance is then 0) | the envelope (rule B1a): one value each |
| `bundle_version`, `n_anchors`, the anchor table | the transfers' anchor heights: the table is ascending and holds exactly the heights the transfers use (B1), with the roots and block hash of the chain at each (B2) |
| the payee table and the tree | `bstmt` (§15.3) through every record's script and every node's shape; the table has one encoding (§15.2) |
| each transfer, in list order | its `lpi` in `bstmt`, and its transfer hash, which the wallet signed |
| each `vout` | `tout_hash` in the transfer hash (§7.3); compact sizes in shortest form only |
| each `vin`'s count and outpoints | `prevouts_hash` in the `dep_sighash` that every input signs (§15.5) |
| each `script_sig` | the deposit-input rule of §15.5: a P2PKH or `TX_PQPKH` coin, push-only, minimal, clean-stack, low-S, so no one without the key can write another script signature that verifies |
| `proof_hash_A`, `proof_hash_B` | the proofs; a different accepted proof of the same `bstmt` needs the bundle's inner proofs (the witness), which a relay does not have |

Whoever holds the witness (the bundle's prover) can re-prove the bundle and so give it another
identifier, as a signer can re-sign; the transfers, nullifiers and outputs are the same, and wallets
track by nullifier and commitment, never by transaction identifier (§15.9).

The proofs are block data beside the transaction (plan §7), each at most `PROOF_BYTES_MAX`
bytes; the transaction commits to them by the two hashes, so re-proving a bundle changes its
transaction identifier and nothing else. The anchor table carries the roots themselves so that
a node refuses a bundle built on another fork by comparing 64 bytes, before any proof is
verified, and so that a watcher can check a bundle's statement from the transaction alone; since
0.4 it carries the anchor block hash for the same reason (rule B2 compares it too).

### 15.2 The tree (SPEC-73)

```
tree    = payees || node                                                         the tree field (since 0.5.1, SPEC-213)
payees  = LE16(P) || payee_1 || … || payee_P                                     the payee table, 0 ≤ P ≤ RECORD_RUN_MAX
payee   = script_len(1) || script                                                script_len 23, 25 or 35: an exact template
record  = LE16(i)                                                                0: unclaimed; 1 ≤ i ≤ P: payee_i
records = record_A || record_I1 || record_T                                      a node of 1 or 2 inputs
        | record_A || record_I1 || record_I2 || record_T                         a node of 3 or 4 inputs
node    = 0x00 || count(1) || records                                            a sub-bundle
        | 0x01 || k(1) || records || node_1 || … || node_k                       a merge of k ≥ 2
        | 0x01 || 0x01 || node_1                                                 a merge of one: no records
```

- **The payee table (since 0.5.1, SPEC-213).** Every distinct payout script of the bundle is written
  once, in the table, and a record names its script by a 2-byte index. `P` is at most
  `RECORD_RUN_MAX` (5,460, the most records a tree holds; more is refused as `PayeeCount` before the
  entries are read). Every entry MUST be a non-empty exact template (below; `HostScript` otherwise),
  and no script may appear twice (`PayeeDuplicate`). A record's index MUST be 0 or at most `P`
  (`PayeeIndex`). **The table is in first-use order and holds nothing unused:** reading the records
  in record order (nodes in preorder, a node's slots in order, §15.4), the first record that names
  payee `i` comes after the first record that names payee `i − 1`, and every payee is named by some
  record (`PayeeOrder`). So a tree with its scripts has exactly one encoding: a decoder that has seen
  payees 1 to `j` accepts only indices 0 to `j + 1` in the next record, and `j = P` at the end.
- **What a record is.** A record is its **script**: the table and the indices are only how the
  script is written. Everything consensus derives from a record (its cell in the node's `attr`,
  §15.3; its pay and the script of its coinbase output, §13.3.3) is computed from the script bytes
  the index resolves to, and no hash, cell or statement input contains an index or the table's
  order. An includer or merging prover that re-points an index, reorders the table or swaps an entry
  changes the scripts of some records, hence their cells and `bstmt`, and has no proof for it;
  re-indexing that leaves every record's script as it was (as when a proven subtree is placed in
  another bundle, whose table differs) changes no cell and no digest.
- A **sub-bundle** holds the next `count` transfers of the list, `1 ≤ count ≤ BUNDLE_LEAVES_MAX`
  (4), and its record list (§15.4).
- A **merge** holds `1 ≤ k ≤ BUNDLE_ARITY_MAX` (4) children and, for `k ≥ 2`, its record list.
  **A merge with `k = 1` has no record list**: the first child follows `k` directly, it carries no
  record and is paid nothing (§13.3.3, SPEC-202, SPEC-207).
- **The record list (since 0.5.1, SPEC-207).** A record node is proved by several proofs, and each
  has its own record, so that each prover is paid at its own script. The **slots**, in the order of
  the encoding:

  | Slot | Proof | Present |
  |---|---|---|
  | `A` | System A's one proof of the node | always |
  | `I1` | System B's left Internal proof (inputs 1 and 2) | always |
  | `I2` | System B's right Internal proof (inputs 3 and 4) | only for a node of 3 or 4 inputs |
  | `T` | System B's Top proof | always |

  The number of records is fixed by the node's input count (its `count` or `k`) and is not encoded:
  3 for 1 or 2 inputs, 4 for 3 or 4. This is System B's canonical split of a node over two Internal
  proofs, `k_L = min(k, 2)` and `k_R = k − k_L`, with no right proof when `k_R = 0`. A decoder reads
  exactly that many records; a list of another length cannot be expressed (the bytes that follow are
  read as the next field and fail there).
- **A payout script (SPEC-203, SPEC-207).** A payee's `script_len` MUST be 23, 25 or 35, and the
  script MUST be exactly one of the payout templates, byte for byte:

  | Kind | Bytes | Template | Output bytes | Consensus sigops at creation |
  |---|---|---|---|---|
  | `TX_PQPKH` (the default) | 35 | `0x20 <keyHash:32> OP_1 or OP_2 OP_CHECKPQSIG` (`0x20 … 0x51` or `0x52`, then `0xc2`) | 44 | 0 |
  | P2PKH | 25 | `OP_DUP OP_HASH160 0x14 <20> OP_EQUALVERIFY OP_CHECKSIG` (`76 a9 14 … 88 ac`) | 34 | 1 |
  | P2SH | 23 | `OP_HASH160 0x14 <20> OP_EQUAL` (`a9 14 … 87`) | 32 | 0 |

  A record with index 0 is **unclaimed** (its script is empty); the slots of one node are claimed or
  not independently. The `share` field of 0.4.9 and 0.5.0 is dropped (0.5.0 required it to be 0): no
  network has activated Yugen, so no deployed parser reads the field; `bundle_version` stayed `0x00`
  for the same reason (it is `0x80` since 0.5.3, §15.1, which marks the kind) and is reserved for changes after activation. The error `Share` is retired.
  The most records one tree holds is 5,460 (1,365 record nodes of 4); with every one a distinct
  P2PKH script that is 5,460 consensus sigops, and a block's run is capped at that number (§13.3.12,
  CB-0), within Ycash's 20,000 block limit. A node of 3 or 4 inputs is 10 bytes and one of 1 or 2 is
  8, claimed or not (0.5.0: 5 unclaimed, 40 with a `TX_PQPKH` record); a `TX_PQPKH` payee costs 36
  bytes once a bundle.
- **Depth.** A sub-bundle has depth 0; a merge has depth one more than the greatest depth of
  its children, which need not be equal. The root's depth MUST be at most `BUNDLE_DEPTH_MAX`
  (5). With the leaf below the sub-bundle, a tree is leaf, sub-bundle, merge 1 to merge 5;
  there is no sixth merge level.
- **Total.** The tree holds at most `BUNDLE_TRANSFERS_MAX` (16,384) transfers, checked by the
  node on the tree. Since 0.4.9 the shape limits admit at most `4 × 4^5` = 4,096, so the check
  cannot fail on a tree that decodes; it is kept (SPEC-201).
- **Proofs (SPEC-109).** A node's proof count is 1 plus its children's counts, a leaf (a
  wallet proof below a sub-bundle) counting 1: a sub-bundle of `n` leaves counts `1 + n`, a
  merge `1 + p_1 + … + p_k`. The root's count is the number of proofs the tree holds, leaves,
  sub-bundles and merges together. After the total, the node MUST refuse a tree whose root
  count exceeds `MAX_TREE_PROOFS` (20,000); the error is `Proofs`.
- The transfer list is the sub-bundles' transfers in preorder; `N` is the sum of the counts.
- Any other first byte is rejected.

What the bound admits (since 0.4.9, SPEC-201). The full tree, 1,024 sub-bundles of 4 under
five levels of merges of 4 (256, 64, 16, 4 and the root, 341 merges), holds 4,096 transfers and
4,096 + 1,024 + 341 = 5,461 proofs, the most any tree within the shape holds; one such bundle
**does not fit** a block at `W` = 4,000,000 since 0.5.2 (SPEC-214): it needs 963,924 bytes
unclaimed and 967,124 with 40 payees, and W5 leaves a bundle 855,089 beside its two root proofs at
0.5.2's `LEAF_RESERVE` (0.5.1: 1,008,089, when it fitted with up to 552 payees). The largest tree
that fits holds 3,619 transfers with 40 payees and 2,499 with every record a different script
(computed, §16.2 "Records and capacity"). Neither
`BUNDLE_TRANSFERS_MAX` (16,384) nor `MAX_TREE_PROOFS` (20,000) can be reached, and no tree that
decodes is refused for either. Both are kept at their 0.4.8 values, and not lowered to the
shape's 4,096 and 5,461, because both proof systems' soundness rows are certified for a tree of
`MAX_TREE_PROOFS` proofs (below) and a row certified for more covers every smaller tree: keeping
the bound needs no re-certification of either system's rows (`yugen-proofs`
`docs/tree-shape-referee.md`, condition 8), and lowering it would buy only a tighter margin. The
shape vectors are in `bundle.json`, kind `tree-shape`: the full 4/4/5 tree accepted (4,096
transfers, 5,461 proofs), a sixth merge level refused (`Depth`), a merge of 5 refused (`Arity`)
and a sub-bundle of 5 refused (`Count`). Until 0.4.8 the shape was 16/16/3 and the kind
`tree-limits` held trees at both bounds.

**Tree-shape privacy (SPEC-201).** No fixed-arity padding: a prover may build any shape within
the limits. The records (payout scripts, count) are public in the record list
(§15.4), so a tree's leaf grouping is public in any case; padding would cost dummy proofs and
hide only the merge grouping, which follows from how hosts merge and says nothing about wallets.
Residual: the merge grouping is public.

The depth and fan-out limits and the proof-count recurrence are part of the bundle statement
(the depth, count and proofs cells of §15.3) and MUST be enforced in the recursion circuits
(BC-2 to BC-4); the transfer total and the bound on the root's proof count are enforced by the
node. **The soundness parameter rows of both proof systems are certified for a tree of exactly
`MAX_TREE_PROOFS` proofs**: each row's tree-wide target counts `MAX_TREE_PROOFS` proofs, and
the node accepts no bundle whose statement counts more. A row certified for fewer is not a
consensus row.

### 15.3 The bundle statement (SPEC-74)

Both proof systems prove one statement about one 32-byte public input, `bstmt`. It is built
from framed hashes (§3.1) only, so both systems hash the same bytes. The statement layer (`lpi`,
`bundle-list`, `bundle-kids`, `bundle-node`, `bstmt`) stays at 32 bytes in 0.4 (SPEC-133,
SPEC-147). A collision of these digests gives proofs for one input and a published bundle with
the other. **Only the published side must be fresh**: it is a statement a node accepts, so its
leaves carry the anchor roots and (through `m`) the anchor block hashes of SPEC-135. **The proven
side need not be**: a leaf circuit does not check P1 against the chain, P7 is any digest the
prover signs with its own key, and a node's `attr` cell is an opaque value, so the proven
side can be computed offline without limit. With `2^k` proven-side digests stored in advance,
finding a published side that collides with one of them takes about `2^(256−k)` evaluations
online, inside the anchor window; at the balance point that is `2^128` stored and `2^128` online,
the generic collision cost of a 256-bit digest. This is the **`2^128` class**, the class of the
category 1 proof soundness these digests sit beside (§18.1: category 1 claimed on attack cost, the
proven bounds stated beside it), so the statement layer is not below
the weakest goal it serves, and 48 bytes would buy nothing while soundness is at category 1. A
release that raises soundness above category 1 raises this layer with it (or binds the newest
anchor block hash, supplied by the verifier, into the root's public input, which makes both sides
fresh: a root-program change, the lead architect's decision, not made here). System A's proofs
carry a 32-byte public input in any case (A.1). §18.2 records the reasoning.

**Leaf public-input digest.** For transfer `i` of the list, with P1 to P9 as the node supplies
them for a leaf proof (§11.1), the transfer's context taken from the bundle (§7.2) and P8 the
consensus `auth_mode` at the block's height:

```
pi_i  = anchor_root(48) || nf_1(32) || nf_2(32) || cm_1(48) || cm_2(48)
     || LE64(fee) || LE64(vb_in) || LE64(vb_out) || m(64) || auth_mode(1) || reg_root(48)       345 bytes
lpi_i = H_leaf-pi(pi_i)
```

Offsets in `pi`: `anchor_root` 0, `nf_1` 48, `nf_2` 80, `cm_1` 112, `cm_2` 160, `fee` 208,
`vb_in` 216, `vb_out` 224, `m` 232, `auth_mode` 296, `reg_root` 297 (0.3: 281 bytes, `auth_mode`
at 248).

**Node digests.**

```
c(script) = 32 zero bytes                                          an unclaimed record, or a slot the node does not have
          = H_host-rec( Hvar_host-script(script) || LE16(0) )      a claimed record

attr = H_node-recs( c_A || c_I1 || c_I2 || c_T )                   every node (since 0.5.1, SPEC-208); 128 bytes

sub-bundle of leaves a .. a+n−1:
  D = H_bundle-node( 0x00 || auth_mode || LE16(n) || Hvar_bundle-list(lpi_a || … || lpi_{a+n−1}) || attr
                     || LE32(1 + n) )

merge of children with digests D_1 .. D_k, proof counts p_1 .. p_k and depth d (1 to 5):
  D = H_bundle-node( d || auth_mode || LE16(k) || Hvar_bundle-kids(D_1 || … || D_k) || attr
                     || LE32(1 + p_1 + … + p_k) )

bstmt = D of the root
```

**The record cells (since 0.5.1, SPEC-208).** A node has four **record cells**, one per slot, in the
order `A`, `I1`, `I2`, `T`. The cell of a claimed record is `H_host-rec(Hvar_host-script(script) ||
LE16(0))` over **the script bytes its index resolves to in the payee table** (§15.2), the value
0.5.0 gave a claimed record, and never over the index; the cell of an unclaimed record, of slot `I2` in a
node of 1 or 2 inputs, and of every slot of a merge of one, is 32 zero bytes. The node's `attr` cell
is `H_node-recs` over the four cells: one formula for sub-bundles, merges and merges of one. The
call absorbs 132 bytes, one Keccak-f; the cells sit at offsets 4, 36, 68 and 100 of the absorbed
input (no padding: 4 bytes of padding would align them on 8-byte lanes and cost a second
permutation). 0.5.0's `host_rec` and `merge_rec` (one record a node, a zero cell for an unclaimed
merge, `H_host-rec` of the empty script for an unclaimed sub-bundle) are retired, so **every node
digest differs from 0.5.0's**, unclaimed trees and the recursion canary statement (§13.2.2) included.

The six cells of a node are `depth` (offset 0), `auth_mode` (1), `count` (2, `LE16`), `content`
(4), `attr` (36) and `proofs` (68, `LE32`), 72 bytes (SPEC-109; version 0.3.1 had the first five,
68 bytes). `count` is the number of leaves or children; `proofs` is the proof count of §15.2.
`proofs` comes last so that `content` and `attr` keep their offsets 8 and 40 in the absorbed
input (after the 4-byte frame), on the 8-byte lanes of the Keccak state; the input is 76 bytes,
one Keccak-f as before. The order is the list order: leaves in a sub-bundle in list order,
children in a merge in tree order. `bstmt` therefore fixes the ordered leaf public inputs, the
shape, every payout record of every proof in its slot, the mode and the number of proofs in the
tree. The digest follows the tree, and is not one flat hash of the list, because a
merge circuit then hashes only its children's 32-byte digests and never the leaves below
them: a flat list would have the top merge of a full tree re-hash 4,096 entries, and a system
whose merge circuit sees only child statements could not compute it at all.

**What a bundle circuit MUST enforce.** A *sub-bundle circuit* of a system, for mode `M`:

- **BC-1.** For each of its `n` leaves (`1 ≤ n ≤ 4`) it takes the 345 bytes `pi_i`, and
  enforces: PC-1, `pi_i[296] = M` (`M` the mode byte, scheme included, §19 item 4), every 48-byte
  value of `pi_i` carried and compared on all 48 bytes (§11.3); PC-2, `pi_i[48..80] ≠ pi_i[80..112]`; and that the leaf
  proof of its own system verifies, against the leaf verification key of mode `M`, for exactly
  the public inputs in `pi_i`.
- **BC-2.** Its public input is `D` computed as above from the `lpi_i` in order, `n`, `M`, a
  32-byte `attr` that it treats as an opaque value (but see BC-6), and `proofs = 1 + n`.

A *merge circuit*, for mode `M`:

- **BC-3.** For each of its `k` children (`1 ≤ k ≤ 4`) it takes the child's six cells,
  recomputes the child's digest from them, verifies the child's proof (of its own system)
  for that digest, and enforces `auth_mode_c = M`, `depth_c ≤ 4` and `proofs_c < 2^17`. Its own
  depth is `1 + max depth_c`, so it is 1 to 5; a sixth merge level has no satisfying
  assignment. The child's `proofs_c` is bound by the child's digest, which the child's proof
  is for, so it is the count the child's own circuit computed; the range check keeps the sum
  of at most 4 children below `2^32` in any arithmetic. `2^17` is kept from 0.4.8 (when an
  honest count reached 69,905): since 0.4.9 an honest count is at most 5,461 (SPEC-201), well
  inside it, and keeping the bound leaves the range check as built.
- **BC-4.** Its public input is `D` computed as above from the children's digests in order,
  `k` (at most 4), `M`, its depth (1 to 5), a 32-byte `attr` that it treats as an opaque value
  (but see BC-6) and `proofs = 1 + proofs_1 + … + proofs_k`, computed as an
  integer and written as `LE32`. It carries its own node's records only through that cell and cannot
  change a child's: a child's records are inside the child's digest. The node recomputes every record
  cell and every `attr` from the encoding (BC-5), so a circuit need not check a script, the number of
  slots, or that a merge of one has four zero cells.
- **BC-5.** No circuit takes a mode, a depth, a count, a proof count or a public input from a
  proof it verifies; all are recomputed or constrained as above. No circuit needs to enforce
  `MAX_TREE_PROOFS`: the node refuses the root (§15.2), and every node's count is below its
  parent's. A circuit MAY also refuse a `proofs` above it. Verification keys are consensus
  constants chosen by `(system, kind, mode)` and, where a system needs it, by count or depth;
  whatever a system adds to `bstmt` in its own public input (a key identifier, a deferred
  claim) MUST be fixed by consensus or recomputed by the verifier.
- **BC-6 (since 0.5.1, SPEC-208): a node proved by several proofs.** A system that proves a
  published record node with more than one proof MUST bind each of them to its own prover's record:
  (a) every proof below the final one states, in the statement that proof is for, a 32-byte
  **record cell** `c` that its prover chooses (the cell of its payout script, or zero), so that the
  proof verifies for no other cell; (b) the final proof's circuit computes `attr` as
  `H_node-recs(c_A || c_1 || c_2 || c_T)`, where `c_1` and `c_2` are exactly the cells stated by the
  proofs it verifies in the left and right position (`c_2` is 32 zero bytes when the node has no
  right proof, enforced), and `c_A` and `c_T` are free 32-byte values of its witness; (c) nothing
  else of the node's statement changes. A system that proves a node with one proof takes `attr` as an
  opaque cell (BC-2, BC-4). **System A** is of the second kind: its sub-bundle and merge programs are
  0.5.0's. **System B** is of the first: its Internal statements carry the cell, and its Top circuits
  (top-0 for a sub-bundle, top for a merge) open `attr`; the Internal statement is B-private (below),
  and this rule is what consensus asks of it. What it gives: a verified Internal proof pays only the
  script its prover built it for, whoever proves the Top; the A proof and the Top proof are each for
  the whole list, so neither can be re-attributed without proving again; and the two systems prove
  one `bstmt`, because `attr` is one value computed from the same four cells. The binding of the
  Internal slots rests on System B alone (only its Top circuit opens `attr`), which is enough: a
  break of System B already lets its finder make System B's proofs without work. Slots `A` and `T`
  are fixed by both root-path proofs of the node, each of which is for the whole cell.
- **How a system proves a merge is its own.** Since 0.4.9 (SPEC-201) System B proves each
  published merge of up to 4 children as internal arity-2 nodes, committed under `H_int`
  (identifier `0xbf`, reserved by SPEC-198, §3.2); these are B-private and not
  consensus-visible: the published node, its six cells and its digest are as above. Since 0.5.1 the
  number of B's proofs of a node is visible in its record list (§15.2), and BC-6 constrains what an
  Internal statement carries; the commitment itself stays B's own.

Cost of the statement hashes: `leaf-pi` absorbs 349 bytes (three Keccak-f, as at 285 bytes in
0.3), a full sub-bundle's list 524 bytes (four), a node 76 bytes (one), and since 0.5.1 the
record cells of a node 132 bytes (one; computed in circuit only by a system under BC-6).

### 15.4 Record attribution (SPEC-76, SPEC-202; T-3)

The record list of a bundle is, in **record order**, every record of every record node: nodes in
preorder (a merge before its children), and within a node the slots `A`, `I1`, `I2`, `T` (§15.2). A
node's range is the transfers under it: a sub-bundle's are the next `count` of the list, a merge's the
union of its children's, so ranges nest and follow from the counts; no encoding can express
overlapping, descending or incomplete ranges. `L_n` and `F_n` (§13.3.3) are taken over these ranges
and are the same for every record of a node. Merging places trees under a new merge with its own
record list: every record below keeps its script and so its cell (its index is rewritten for the
merged bundle's payee table, which changes no digest, §15.2), and its range moves by the number of
transfers before it. A record is bound into `bstmt` through its node's `attr` cell, in its slot, so neither a merging
prover, nor another prover of the same node, nor the node that issued the work, nor the includer can
alter, drop or move a prover's record, or attribute another's transfers to itself, without a proof
for a different statement (BC-6 for System B's Internal proofs). A prover chooses only its own slot's
script; consensus fixes the pay (§13.3.3). A record pays only if its node is in the bundle as
published.

**Who knows the list when (informative).** An Internal proof needs only its own prover's script. The
A proof and the Top proof of a node are for the whole list, so their provers are designated together,
once the node's Internal proofs are verified; reissuing either task to another script voids the
other's proof (Appendix B). An Internal proof carries over to any list that names its cell.

### 15.5 Value balances in a bundle (SPEC-77, SPEC-78)

A bundled transfer may have a value balance. Its transparent side is listed with it and is its
own: transfer `i` has outputs `vout_i` and inputs `vin_i`, and

```
sum of the values of vin_i + vb_out_i = sum of the values of vout_i + vb_in_i
```

exactly; nothing of a transfer's transparent value goes to the miner (the fee is the in-pool
`fee`). `vin_i` is empty unless the transfer is a deposit.

- **Withdrawal** (`vb_out > 0`): `vout_i` sums to `vb_out` (B1). The outputs are bound by the
  transfer hash (`tout_hash`, §7.3), which the wallet signed and both proofs cover through P7,
  so a host cannot redirect them.
- **Deposit** (`vb_in > 0`): `vin_i` funds it; `vout_i` (possibly empty) is change, bound by
  the transfer hash in the same way.
- **Outpoints.** The outputs of a bundle transaction are the concatenation of the `vout_i` in
  list order; output `j` of transfer `i` has index (number of outputs of transfers before `i`)
  `+ j`. Indices do not depend on which transfers are applied. Outputs of a transfer that is
  not applied are never created.

**Deposit signatures.** Input `k` (from 0) of deposit `i` is verified by the script
interpreter with the rules in force at the block's height, with these differences:

```
prevouts_hash = Hvar_dep-prevouts( outpoint_0 || … || outpoint_{n−1} )        outpoint = txid(32) || LE32(index)
dep_sighash   = H_dep-sig( LE32(BRANCH_ID) || network || transfer_hash_i(48) || prevouts_hash
                        || LE32(k) || outpoint_k || LE64(amount_k) || Hvar_dep-script(script_code_k) )     165 bytes
```

- **the coin (since 0.5.4).** The coin the input spends MUST have a P2PKH or `TX_PQPKH` script,
  byte for byte the templates of §15.2 (`76 a9 14 <20> 88 ac`, or `20 <32> 51|52 c2`); any other coin,
  P2SH among them, deposits by a leaf transfer (`bundle.json` kind `deposit-script`);
- **the verification flags (since 0.5.4).** The input is verified with the flags in force at the
  block's height and, in addition, `SCRIPT_VERIFY_STRICTENC`, `SCRIPT_VERIFY_LOW_S`,
  `SCRIPT_VERIFY_SIGPUSHONLY`, `SCRIPT_VERIFY_MINIMALDATA` and `SCRIPT_VERIFY_CLEANSTACK` (Ycash's
  `src/script/interpreter.h`; strict DER is always enforced). With the template, the script
  signature is then exactly the pushes the template consumes, each in its minimal form, with a
  low-S ECDSA signature, so it is fixed by the signature and the key;
- every signature check of the input signs `dep_sighash` in place of the transaction's
  signature hash, and accepts only hash type `SIGHASH_ALL`; `script_code` is as in ZIP 243;
- the input's sequence is `0xffffffff` and the lock time is 0, so a script that needs
  `OP_CHECKLOCKTIMEVERIFY` or `OP_CHECKSEQUENCEVERIFY` cannot be a deposit input in a bundle
  (it deposits by a leaf transfer);
- an opcode or rule that inspects the spending transaction sees one whose inputs are `vin_i`
  and whose outputs are `vout_i`.

A coin with another script, or a script signature that fails the added flags, is a failure of
script verification: the bundle is invalid (rule B6), as for a signature that does not verify,
since the host can check it once and it never changes. A skipped deposit (S1, S2) is not verified;
since 0.5.5 S2 also skips a coinbase coin, a coin of the same block and a coin a rule module tracks
(§15.6), and such coins deposit by a leaf transfer.

The digest names the deposit's transfer and nothing else of the bundle, so a host can place
the transfer in any bundle, next to any other transfers, without a new signature. It cannot
redirect: the signature authorises spending exactly these outpoints, together, for exactly
this transfer, whose commitments, value balance and change outputs are in `transfer_hash`.
An input is spent only if its transfer is applied (§15.6), so a skipped deposit spends
nothing.

**Signature operations (since 0.5.4).** The outputs a bundle creates count toward Ycash's block
limit of 20,000 signature operations exactly as the same outputs of a transaction would (the legacy
count of each output script: 1 for P2PKH, 0 for P2SH and `TX_PQPKH`, §15.2's table, and the legacy
count of any other script), whether or not the transfer is applied, since the count is taken from
the bytes; a deposit's script signatures are push-only and count 0, and its coins are not P2SH, so
they add no P2SH count. The coinbase record run's cap (§13.3.12) is unchanged; a block builder keeps
the sum within the limit.

### 15.6 Node rules for a bundle (SPEC-75, SPEC-80; T-2)

For a bundle transaction in a block at height `h`, in this order:

- **B0 (state).** The pool is not in frozen mode, not paused and not under the bundle-only
  halt, in the state left by the transactions before it in the block.
- **B1.** The field decodes (§15.1).
- **B1a (envelope, since 0.5.4).** The transaction has no transparent input, no transparent
  output and no Sprout or Sapling part of its own, its lock time is 0 and its expiry height is
  `h_a + ANCHOR_WINDOW`, `h_a` the bundle's anchor height (§15.1, "The envelope"). Its transparent
  inputs and outputs are those of its VB records, spent and created by B6 only.
- **B2 (anchors).** Every table slot resolves at `h` (§8.2, the activation bound included), and
  each entry's `anchor_root`, `reg_root` and `block_hash` equal the node's note-tree root,
  exit-registry root and block hash at that height.
- **B3 (public inputs).** For each transfer: `transfer_hash` and `m` (§7.3, §7.4) with the
  context of §7.2, then P1 to P9 with P8 the mode byte `auth_mode[scheme] + 2(scheme − 1)` of the
  bundle's one scheme at `h` (§19 item 4; `auth_mode` itself while only scheme `0x01` is
  enabled). PC-2 holds by
  decoding; PC-1 holds because the node sets P8.
- **B4 (statement).** `lpi_i`, the node digests and `bstmt` (§15.3).
- **B5 (proofs).** Both proofs are present, have the committed hashes, are at most
  `PROOF_BYTES_MAX` bytes, and each system's bundle verifier accepts its proof for `bstmt`
  with the verification key of the consensus mode. B1 to B5 do not read the nullifier set or
  the transparent outputs, so their result holds wherever in a block the bundle is placed.
- **B6 (transfers, in list order).** Each transfer is evaluated against the state left by all
  earlier transactions of the block and all earlier transfers of this bundle. First, a
  transfer with `vb_out > K` (the window's gross cap, §13.3.5) makes the **bundle invalid**,
  whether or not the transfer would be skipped (SPEC-99, model B-4): `K` never falls while the
  pool is not frozen, so the host checks it once. Likewise (since 0.5.5, SPEC-215), a record
  output whose script is a vault primitive act, or matches the vault (V) or intent (I) template
  skeleton of the vault primitive (a malformed instance included), makes the **bundle invalid**,
  whether or not the transfer would be skipped: the test is a pure function of the script. Then
  it is **skipped** if, in this order:
  - **S1.** `nf_1` or `nf_2` is in the nullifier set (spent on chain, earlier in the block, or
    earlier in this bundle, by a transfer or an exit reveal); or
  - **S2.** it is a deposit and an input's outpoint is not an unspent transparent output, or
    is one that may not be spent at `h` (coinbase maturity, exit maturity, a queued
    withdrawal's lock, a voided output), or (since 0.5.5) is the output of a coinbase
    transaction, mature or not (SPEC-216), or was created in the same block, or is a coin that a
    rule module registered on the vault primitive tracks in its state after the block's parent
    (for YED: a token, a vault, an intent or an attestor bond; SPEC-215). The module's answer is
    taken once per bundle for all its eligible deposit coins (those that no earlier clause of S1
    or S2 skips), and has three states, tracked, not tracked or unknown; unknown is never "not
    tracked" (see "The module's answer" below); or
  - **S3.** it is a deposit and `B + vb_in − fee > cap(h)` (§13.3.6).

  A skipped transfer changes nothing: no nullifier, no commitment, no input spent, no output
  created, no fee, nothing in `G`, `I` or the queue. Otherwise the transfer MUST pass, or the
  **bundle is invalid**: for a deposit, script verification of every input (§15.5) and the
  balance equation of §15.5 with the inputs' values; for every transfer,
  `B + vb_in ≥ vb_out + fee` (§13.3.2). It is then **applied**: its nullifiers are added, its
  commitments appended (`cm_1`, then `cm_2`), `B` changes by `vb_in − vb_out − fee`, its
  inputs are spent, and its outputs are created; a withdrawal is classified by §13.3.5 with
  `a = vb_out` at this point and its outputs are immediate, maturing or queued accordingly
  (a queued withdrawal is applied; its outputs wait in the queue). Change outputs of a deposit
  are ordinary outputs.
- **B7 (zero-applied rule).** At least one transfer was applied; otherwise the bundle is
  invalid.
- **B8 (provers' pay).** Each claimed record is owed `pay(n)` of §13.3.3 from the bundle's applied
  fees; the block's coinbase pays the run (§13.3.12).
- **B9 (undo).** The node records the indices of the applied transfers (the **applied mask**;
  since 0.5.5 it is also the record of every S2 decision the module made, read back when the block
  is re-validated, below), the nullifiers added,
  the number of commitments appended, the inputs spent with their coins, the outputs created,
  and `B`, `G`, `I` and the queue length before the bundle. Disconnecting the block reverses
  exactly this record, together with the block's own record (§13.3.2), which holds `G`, `I`
  and the window before the block for every block (SPEC-98).

Why each case is a skip or a failure. A condition that someone other than the host can bring
about after the host built the bundle is a skip: a nullifier spent first (S1), a transparent
input spent first by its owner (S2), deposits by others filling the value cap (S3). Otherwise
a wallet could void a host's whole bundle, and the fees of everyone in it, at the price of one
transfer. A condition that the host can check once and that never changes is a failure: a
signature that does not verify, inputs that do not balance. A pool balance that would go below
zero cannot occur while both proof systems are sound, and is a failure so that it is never
passed over quietly. Script verification runs only on a transfer that S1 and S2 let through,
because a spent input has no script to verify against.

**Records and the rules that read `vin`/`vout` (since 0.5.5; SPEC-215, SPEC-216).** A bundle's
records spend and create transparent coins outside the transaction's `vin` and `vout` (B1a), so a
rule that reads only those (the vault primitive, its registered rule modules, Ycash's rule that a
coinbase coin is spent only into the shielded pool) never sees them. Such coins deposit, and such
outputs are paid, by a leaf transfer, whose `vin` and `vout` those rules read.

- *Inputs are a skip.* A bundle may name a coin that does not exist yet, so a holder of a signed,
  unbroadcast module transaction could otherwise void a bundle (and its proving work) by
  broadcasting it after the bundle is built. As a skip only that record is lost, unless every
  transfer is skipped (B7).
- *The parent's state and the same-block clause.* A coin of an earlier block is decided exactly by
  the module's state after the parent (whether a coin is tracked is fixed when it is created). Only a
  coin of the same block could have become tracked earlier in that block, and the same-block clause
  skips it without the module's in-block state. Block connection, block templates, the mempool and
  re-validation therefore decide alike.
- *The coinbase clause.* A leaf deposit of a coinbase coin is subject to Ycash's coinbase shielding
  rule, which a record does not reach; skipping every coinbase coin in a bundle keeps one outcome on
  every node line without restating that network-dependent rule here.
- **The module's answer.** It is a node's local fact. It is **unknown** when the node's module state
  is not at the block's parent or cannot be read. A node whose answer is unknown while connecting a
  block MUST NOT decide the block either way: it stops (a node failure, not an invalid verdict, so
  the block is never marked invalid) and connects it once its module state is rebuilt. A mempool or
  a block template refuses the bundle for the moment. The module's state MUST be maintained by every
  validating node of a network from the upgrade's activation.
- **Re-validation from the applied mask.** When a node re-validates a block of its active chain
  (a database check at start-up, `verifychain`), the module's state after that block's parent is
  gone. It takes the module's decisions from the block's undo data: a record that every other rule
  applies and the recorded applied mask lists as skipped was the module's skip. Every other rule is
  re-decided and checked as before.
- *Outputs are a failure.* They are fixed by the bundle author and the test reads the script only,
  so no later transaction can trigger it.

Interactions, each modelled in `tests/bundle.rs` and fixed by `bundle_rules.json`:

- *Skip rule and value balance.* A skipped deposit spends no input and a skipped withdrawal
  creates no output; each transfer balances by itself, so transparent value plus pool balance
  changes by exactly the applied fees.
- *Skip rule and provers' pay.* A skipped transfer counts in no `F_b`, `L_n` or `F_n`; the pay never
  exceeds `POT_b`; a merge of two bundles has the pot of their fees together, paid by work over
  every record of both and the merge's own records (since 0.5.0 a prover's pay depends on the bundle it ends
  in, not only on its own node).
- *Skip rule and the zero-applied rule.* A bundle is its transfers in order: connecting them
  as one-transfer bundles gives the same state, a skipped transfer being a bundle that is
  invalid alone.
- *Outflow cap, queue and maturity.* Withdrawals of a bundle draw on the window's `K` and `Ks`
  in list order; a bundle never takes `G` above `K` or `I` above `Ks`; a queued withdrawal is
  debited from `B` here and never again (SPEC-96); a withdrawal above `K` is a failure.
- *Frozen mode.* Outputs created by a bundle are voided at a freeze exactly as a leaf
  transfer's (§13.3.8): unmatured and queued ones become claims.
- *Reorganisation.* Disconnecting restores the nullifier set, the tree length, `B`, `G`, `I`,
  the queue and the transparent outputs; a nullifier that a skipped transfer shares with an
  earlier block stays spent (T-2).

### 15.7 What the node recomputes and what the proofs give

| From the on-chain bytes and chain state, the node computes | From the proofs, the node takes |
|---|---|
| every transfer hash and `m`; every public input P1 to P9; `lpi_i`; every record cell and `attr`, every node digest and `bstmt`; the anchor roots (compared with its own); fees; value balances; which transfers apply; the provers' pay and the coinbase record run; the turnstile | one bit per system: the bundle verifier accepts `bstmt` |

Nothing a proof carries (a depth, a count, a proof count, a list, a mode, a record) is trusted or used;
each is in the transaction and bound through `bstmt`.

### 15.8 Mode 1 in a bundle (SPEC-88)

All leaves of a bundle share the consensus mode of the bundle's one scheme: P8 of every leaf is
the mode byte in force for that scheme at the block's height (B3, §19 item 4), every node digest
carries it, a sub-bundle circuit enforces it on
each leaf (BC-1) and a merge circuit on each child (BC-3). There is no mixed bundle. A bundle
proven for one mode has another `bstmt` under the other mode, so it stops being valid at the
height where the mode changes; wallets and hosts re-prove (in mode 1 a leaf proof needs no
signature, §11.5).

### 15.9 Wallet and host rules

- Wallet rule: a wallet tracks its transfers by nullifier and commitment, never by
  transaction identifier; it credits outputs only as applied outputs (§7.8).
- Host rule: before it bundles a deposit, a host verifies the input scripts against
  `dep_sighash`, with the coin templates and added flags of §15.5 (since 0.5.4), and the balance
  equation; a bundle with a deposit that fails either is invalid (B6). A host writes the envelope
  of §15.1 (lock time 0, expiry `h_a + ANCHOR_WINDOW` from the first table entry, no transparent
  part of the transaction's own).
- Host rule (since 0.5.5): a host bundles only confirmed deposit coins that are not coinbase outputs
  and that no rule module tracks, writes no record output that is a vault primitive act or a V or I
  template (§15.6), and does not build a bundle made only of deposits from one untrusted source,
  since each depositor can turn its deposit into a skip and a bundle with no applied transfer is
  invalid (B7).
- Relay policy (not consensus): admission by fresh fees and the dead-weight rule are the
  plan's §7 ("Mempool rules", steps 1.6 and 2.4); the bytes-saved rule is its §5 and step 2.3.

## 16. Fees and weight

### 16.1 Fees (SPEC-81)

```
fee = BASE_FEE × 2^fee_class                          a transfer without flag LEAFFEE
fee = BASE_FEE × 2^fee_class + LEAF_PROOF_FEE         a transfer with flag LEAFFEE
LEAF_PROOF_FEE = WEIGHT_RATE × LEAF_RESERVE / 1000
```

- A bundled transfer pays `f × m`. A leaf transfer MUST set `LEAFFEE` (§7.9) and so pays, in
  addition, the relay rate on the block weight reserved for it (§16.2): it pays for its own
  proofs' place in the block.
- The surcharge is a constant, not a function of the proofs' actual length, so that the fee
  is known before the proofs exist (P4 is an input to them), and so that every leaf transfer
  pays the same and the fee carries no information beyond "leaf" (§7.7).
- It is part of the one in-pool `fee`: C7, P4 and the turnstile treat it as fee. No circuit
  changes. In a bundle (since 0.5.0, SPEC-202) it counts in `F_b` and so in the provers' pot, and
  not in the fee density `F_n` (§13.3.3), which uses the class fee `c(t) = BASE_FEE × 2^fee_class`.
- A transfer with `LEAFFEE` MAY be bundled (a host may absorb a leaf transfer from the
  mempool); its fee stays what the wallet signed. A wallet that wants the cheaper fee makes
  the transfer without the flag and can then use the leaf route only by making it again.

### 16.2 Block weight (SPEC-82)

The weight of a transaction is its bytes in the block plus the bytes of every proof it commits
to; the weight of a block is its bytes plus the bytes of every proof its transactions commit
to. A block MUST satisfy, in this order:

- **W1.** every proof is at most `PROOF_BYTES_MAX` (1,835,008) bytes;
- **W2.** block bytes are at most `BLOCK_BYTES_MAX` (2,000,000);
- **W3.** block weight is at most `BLOCK_WEIGHT_MAX` (`W` = 4,000,000);
- **W4.** every leaf transfer transaction (canary-root and single-system canary claims
  included) weighs at most `LEAF_RESERVE`, has at most `LEAF_BYTES_RESERVE` bytes, and
  commits to a system A proof of at most `LEAF_PROOF_MAX_A` bytes and a system B proof of at
  most `LEAF_PROOF_MAX_B` bytes (a single-system canary claim carries its system's proof
  only; SPEC-132);
- **W5.** the bundle transactions and recursion canary claims (§13.2.2) of the block together
  weigh at most `W − LEAF_RESERVE` and have at most `BLOCK_BYTES_MAX − LEAF_BYTES_RESERVE`
  bytes (SPEC-104, models W-1, W-2). Since 0.5.0 (SPEC-205) a bundle's weight and bytes here include
  `9 + len(s)` for every script `s` of the record run (§13.3.3) that the bundle pays first in block
  order (the first bundle with a claimed record of `s` and `pay > 0`); scripts whose value `v_s` is 0
  have no output and are not counted. The term counts the run's outputs only, never the coinbase
  `scriptSig` (a Yellowback quote tag, an extra nonce) or the head outputs. An assembler that reorders
  bundles re-evaluates it.

**Coinbase room (informative, SPEC-205; recounted at 0.5.1, SPEC-211).** Per output: `TX_PQPKH` 44
bytes (the default case), P2PKH 34, P2SH 32. One script is one output a block, however many proofs it
is paid for, so the run has as many outputs as the block's bundles pay distinct scripts: the number
of miners that proved, not the number of proofs. Sized with post-quantum outputs:

| Distinct paid scripts | `TX_PQPKH` (default) | P2PKH | P2SH | Consensus sigops (P2PKH / PQ / P2SH) |
|---|---|---|---|---|
| 40 (a bundle proved by 40 miners) | 1,760 B | 1,360 B | 1,280 B | 40 / 0 / 0 |
| 2,005 (`N` = 1,500: 502 nodes, 502 A proofs and 1,503 B proofs, every record a fresh script) | 88,220 B | 68,170 B | 64,160 B | 2,005 / 0 / 0 |
| 5,460 (one full tree, every record a fresh script; `RECORD_RUN_MAX`) | 240,240 B | 185,640 B | 174,720 B | 5,460 / 0 / 0 |

The last row is the worst case of any block (CB-0, §13.3.12): 5,460 consensus sigops, 27.3 % of
Ycash's 20,000 block limit (P2PKH counts 1 at creation, `TX_PQPKH` and P2SH 0), leaving 14,540 for
the block's other transactions, and 240,240 bytes, which W5's term charges to the bundles. 0.5.0's
rows were 40, 502 and 1,365 scripts (one record a node).

**Records and capacity (informative, since 0.5.1; every figure computed, `weight.json` kind
`capacity`).** Records are bytes of the bundle transaction and the run is bytes of the coinbase, both
inside W5. With the two root proofs at the sizes used below (875,309 and 713,602 bytes), W5 leaves
4,000,000 − 1,556,000 − 875,309 − 713,602 = **855,089 bytes** (0.5.1: 1,008,089) for a bundle's transaction and its
run. Counting, as the capacity figure below does, a transfer at 232 bytes, plus the tree field (2 +
36 a `TX_PQPKH` payee, and 2 bytes a node plus 2 a record) and the run (44 a payee), for the tree of
`N` transfers built in groups of four:

| One bundle | Bytes | Fits |
|---|---|---|
| the full tree (4,096 transfers, 1,365 nodes, 5,460 records), no record claimed | 963,924 | no (0.5.1: yes) |
| the full tree, every record claimed, 40 distinct scripts | 967,124 | no (0.5.1: yes) |
| 40 distinct scripts | 3,619 transfers at most | — |
| the full tree, every record claimed, `P` distinct scripts | 963,924 + 80 `P` | no `P` (0.5.1: while `P` ≤ 552) |
| every record a different script | 2,499 transfers at most (0.5.1: 2,946) | — |
| `N` = 1,500 (502 nodes, 2,005 records), 40 distinct scripts | 356,216 | yes |
| `N` = 1,500, every record a different script | 513,416 | yes |

So with the payee table a bundle proved by 40 miners carries almost as many transfers as an unclaimed
one (under 0.5.1, with up to 552 the same 4,096); a distinct script costs 80 bytes once (36 in the table, 44 in the run) however
many proofs it is paid for. Without the table (a script written in every record, 36 bytes a record)
the full tree with every record claimed would not fit at any number of payees (1,151,322 bytes at
40), and about 3,585 transfers would (0.5.1's room; not restated). An assembler sizes a bundle with its table and the run counted.

`weight.json` holds these figures (`sizing`, and since 0.5.1 `record-count`: 502 nodes and 2,005
records for 1,500 payments, 1,365 nodes and 5,460 records for the full tree), the term over repeated
scripts across bundles
(first-paid order), reordered bundles, a skipped record that does not pay first, scripts scaled to
0 excluded, and W5 at its limit with the term and one byte over.

**The leaf limits are derived (SPEC-132).** The constants of W4 are not chosen; they are read
off the certified leaf rows that Appendix A names (system A's consensus leaf rows 7 and 8,
system B's category-1 row):

```
LEAF_PROOF_MAX_X = max over system X's consensus leaf rows, both modes and every admitted
                   shape, of the row's longest proof (every query position distinct, salts
                   and paths at their full length)                             X = A, B
LEAF_RESERVE     = ceil((LEAF_PROOF_MAX_A + LEAF_PROOF_MAX_B + LEAF_BYTES_RESERVE) / 1000) × 1000
LEAF_PROOF_FEE   = WEIGHT_RATE × LEAF_RESERVE / 1000
```

The margin is the rounding up to whole thousands of bytes and nothing more: the per-proof
limits are the rows' maxima, so a leaf transfer that meets them and `LEAF_BYTES_RESERVE` is
within `LEAF_RESERVE` by construction, and reserving more would only take weight from the
bundles. A release that changes a leaf row, a salt length, a hash or digest length of a leaf
proof, or a package size restates `LEAF_PROOF_MAX_A`, `LEAF_PROOF_MAX_B` or
`LEAF_BYTES_RESERVE` and with them `LEAF_RESERVE` and `LEAF_PROOF_FEE`, in the same release.
**Current values (0.5.2, SPEC-214)**, at the revision-9 rows (SPEC-168) and profile Y's salts,
taking for each system the larger of measurement and the calculator (`yugen-proofs` `soundness`,
`category.py`; derivation in `spec/note-0.5.2-leaf-limits.md`):
`LEAF_PROOF_MAX_A` = 719,116: system A's row 8 leaf (`2^22`, rate 1/4, mode 0) at the built counts
234, 166, 169, 186, as 692,504 measured at the 0.4 counts and 64-byte salts plus the calculator's
26,612 from those counts and salts to these (the calculator alone gives 711,871; mode 1 639,465;
measured at these counts 638,196). `LEAF_PROOF_MAX_B` = 817,736: system B's category-1 leaf at
192 queries, rate 1/8, 96-byte salts, route S, the `2^18` leaf: the largest measured leaf
(766,192, T1b; T1 758,896, profile-Y chain 759,024, the `cat1t,blake3` fixture 758,800) plus the
calculator's margin from expected to worst case (every query position distinct, paths at full
length) at that shape, 51,544 (the calculator alone: 703,714 expected, 747,954 worst).
`LEAF_BYTES_RESERVE` = 18,480 (unchanged): the transfer with two long ML-KEM-1024 packages is
4,612 bytes (232 + 8 + 2 × 2,186) and the envelope and transparent parts 13,868. Sum 1,555,332;
**`LEAF_RESERVE` = 1,556,000** (0.4 to 0.5.1: 1,403,000); `LEAF_PROOF_FEE` = 155,600 zatoshi;
bundles and recursion claims keep `W − LEAF_RESERVE` = 2,444,000 of weight and 1,981,520 block
bytes (W5). `bundle_rules.json` kind `leaf-size` shows profile Y's pairs and 0.5.2's measured pairs accepted, one byte more refused, and
the 0.3.4 limits (`result_0_3_4`) refusing them. Version 0.3.3 set `LEAF_RESERVE` = 1,150,000 from
the plan's E1 size targets, below every measured leaf pair (`result_0_3_3`).

**Capacity (informative, SPEC-145; `W` is not changed).** The specification fixes no
transfers-per-block figure; this is what the parameters give, counting a bundled transfer's
232-byte record only (an upper figure: packages, outputs and the tree add bytes) and the two root
proofs at the sizes the decision record gives (system A 875,309 bytes measured, system B 713,602):

```
transfers a block at W = 4,000,000:  (4,000,000 − 1,556,000 − 875,309 − 713,602) / 232 = 3,685
W that restores 5,150 transfers:     1,556,000 + 875,309 + 713,602 + 5,150 × 232 = 4,339,711 bytes (about 4.34 MB)
```

The referee report gives 4,388 transfers and 4.18 MB (4,176,711 bytes) with `LEAF_RESERVE` =
1,393,000 (the calculator's figure for both leaves); the record's revision 2 gives the range 4,345
to 4,405 and 4,172,711 to 4,186,711 bytes for the reserves 1,389,000 to 1,403,000. 0.3.4's 200-byte
record and 1,353,000 reserve gave 5,290 by the same formula. The block weight is the lead
architect's call (with proof pruning, which the specification does not yet state). **Since
0.5.2 (SPEC-214) the leaf limits are restated at the revision-9 rows** and the capacity figures above
follow them (0.4 to 0.5.1: 4,345; 4,186,711); **the root proof sizes are still to be restated
from measurement at the revision-9 query counts** (SPEC-168: the "every t" convention adds 1.8 % to
3.7 % of proof bytes by the size model, `yugen-proofs` `docs/decision-qrom-counting.md` §2.2); they
stand here as provisional figures at the earlier counts, and the fee figures below use 0.4's 4,345 as a
reference load only (not restated in 0.5.2). The fee budget of §13.3.5 (SPEC-148, per block since 0.4.1, SPEC-156, with
the excess counted to `G` since 0.4.2, SPEC-167) does not change capacity: every transfer that fits
is valid and applied, and only who receives its fee changes. At these figures, `RATCHET_C0`, the
provisional `OUTFLOW_FEE_PERMILLE` = 250 and `OUTFLOW_FEE_EXCESS_PERMILLE` = 500, a block is paid
its fee income in full up to 581 bundled transfers at `BASE_FEE` whatever the window's withdrawals
(`kf` = 56,966,145 zatoshi) and up to 1,743 (40.1 % of the 4,345 a full block holds; `kf + af` =
170,898,436 zatoshi) while the gross cap has room; a full block pays its miner and hosts 1.709 YEC
of its 4.258 YEC of fee income (0.4.1: 0.570 YEC) and the rest to the reserve, and the excess it
is paid is counted to `G`, so under sustained full blocks half of `K` a window goes to fees and
honest withdrawals beyond the other half queue. `LEAF_PROOF_FEE` (0.4's 140,300; 155,600 since 0.5.2) is unaffected, since the
leaf route's fee income (at most 1,872,976 zatoshi a block since 0.5.2) stays below `kf`. That the miner of a
full block is still paid below the fees its block carries is the trade the fee constraint of
§13.3.1 asks each release to make against its design load; paying it in full at `RATCHET_C0`
would need a higher `OUTFLOW_FEE_PERMILLE` and with it a higher forger's rate (SPEC-167). (0.4:
`Kf` = 2,625 YEC a window, reached by full blocks in a window's 617th block.)

**The reservation.** By W5 the bundles and recursion claims of a block leave `LEAF_RESERVE`
of weight and `LEAF_BYTES_RESERVE` of block bytes unused, and by W4 no valid leaf transfer
needs more of either: whatever bundles a block holds, a leaf transfer fits beside them, in
weight and in bytes. Only other transactions, which the miner chooses, can take that room.
`LEAF_BYTES_RESERVE` (18,480) is a transfer with two long packages (4,612 bytes) and 13,868
bytes of transaction envelope and transparent parts, the leaf transaction's bytes without its
proofs. Version 0.3 reserved weight only: proofs count to
weight and not to block bytes, so bundles within W5 (1,990,000 bytes with 800,000 proof bytes)
could fill the block bytes and leave no room for a leaf of 17,456 bytes (W-1). And W4 bounded
recursion claims too, though a recursion claim carries a bundle proof of up to
`PROOF_BYTES_MAX`, so a system whose one-leaf sub-bundle proof exceeds about 1,149,000 bytes
could never have its recursion canary claimed (W-2); a recursion claim now counts with the
bundles, and a miner who includes one makes room by leaving bundles out, which its bounty pays
for. The verify-unit limit is a separate rule (step 1.4).

## 17. Host indexes

These are definitions for hosts and wallets (plan step 1.10; step 0.8 found the need for
them). Consensus reads none of them, and none touches the wallet statement. A host builds
every record from applied outputs only (§7.8), and a wallet verifies what it is served: it
recomputes the commitment and proves it against a committed root (R-7).

### 17.1 Incoming-tag index (SPEC-90; served whole since 0.4.4, SPEC-176; slim layer since 0.4.5, SPEC-184)

One **slice** per day: the outputs applied in blocks of height `h` with
`floor(h / DAY_BLOCKS)` equal to the slice. Every applied output has a slot (fillers are
indistinguishable from tags).

```
slot (60 bytes) = itag_j(6) || count(1) || LE40(position) || j(1) || nf_1(32) || iamt_j(8) || 7 zero bytes
```

`position` is the tree position of `cm_j`. The slot carries `nf_1` and `j` because the
recipient derives the amount pad, `rho_j` and `rcm` from them (§7.6, §9.2) and then recomputes
`cm_j` itself; the commitment is not in the slot.

- **The slice since 0.4.4 (SPEC-176).** A host serves a slice as its slots in position order,
  one per applied output, each with `count = 1`, and every wallet downloads every slice whole
  (§17.8); no tag table is built for incoming tags and no private retrieval is used for them.
  The holder scans it (§9.3). Since tags are per payment, a tag table would no longer find a
  request's payments, and its `count` field, which before 0.4.4 published how many outputs of a
  slice shared one request tag (finding L-1), is gone with it. Size: 60 bytes per applied output.
  At full blocks (`BLOCK_BYTES_MAX` 2,000,000, 232-byte transfers, two outputs each) that is at
  most about 17,240 outputs a block, 19.9 million a day, about 1.19 GB a day; at ten transfers a block,
  23,040 outputs and 1.38 MB a day. `host_index.json` kind `itag-slice`.
- **Two layers since 0.4.5 (SPEC-184).** A host serves each slice in two layers:
  1. the **slim slice**: `itag_j(6) || n_j(8)` per applied output, 14 bytes, in position order
     (position implied by order; `n_j = trunc_8(H_nonce(nf_1 || j))`, §7.6). Every live wallet
     downloads every slim slice whole (§17.8 item 2), from one host of its pair, and asks the
     other host for `H_slim` of each completed slim slice; the two MUST agree (SPEC-187);
  2. the **full slots** above, 60 bytes, which a live wallet never downloads whole: it fetches
     the slot of each match by a slot query (§17.8 item 3). A restore downloads the full slots
     whole (§17.8 item 4).

  Size of the slim layer: 14 bytes per applied output, about 278 MB a day at full blocks and
  323 KB a day at ten transfers a block (§17.8 for the totals with query traffic). Wallet rule
  (SPEC-187, referee m-2; since 0.4.6 SPEC-192, models S-1): on **every** slot answer, real or
  cover, the wallet checks by the same rule that the slot at index `i` carries the slim entry at
  `i` of the downloaded slim layer (`itag_j`, and `trunc_8(H_nonce(nf_1 || j))` from the fetched
  slot), that the position is `i`'s, that `count = 1` and that the padding is zero; a mismatch, or
  a disagreement between the two hosts' `H_slim`, is a host fault: the wallet reports it and uses
  the other host, identically whichever answer failed and at a time that does not depend on it
  (§17.8 item 3). Before 0.4.6 a cover answer was discarded unchecked, so a host that corrupted one
  answer learned from the wallet's reaction whether that query was real. A host
  that serves a wrong slim entry can hide a payment, as it could drop a slot before 0.4.5; the
  hash comparison makes it detected unless both hosts serve the same wrong bytes.
  `host_index.json` kind `itag-slice` fields `slim`, `slim_hash`, `fetched`.
- **The tag table** (kinds `0x01` and `0x02` until 0.4.3; since 0.4.4 used only by §17.2 with
  kinds `0x03` and `0x04`). **Bucket.** 256 bytes: four slots, then 16 zero bytes. A free slot is
  all zero; a used slot has `count ≥ 1`.
- **Count and overflow (R-31).** Of the outputs of a slice that carry one tag, the one with
  the lowest position is in the main table, with `count` the number of such outputs (255 if
  more). The others, in position order, have ordinals 2, 3, …; the output with ordinal `o` is
  in the overflow table, in a slot whose `count` is `o` (255 if more), on page
  `floor((o − 2) / 4)`.
- **Placement.** A table is `n` buckets followed by `s` stash buckets; `n` and `s` are
  published with the slice. With `kind` `0x01` (main) or `0x02` (overflow):

```
b_i = LE64( trunc_8( H_idx( kind || i || LE32(slice) || tag padded with zeros to 8 bytes || LE16(page) ) ) ) mod n       i = 0, 1
```

  with `page = 0` in the main table. A slot is in bucket `b_0`, in bucket `b_1`, or in a
  stash bucket.
- **Lookup.** A wallet reads buckets `b_0` and `b_1` and the stash of the main table; if it
  finds its tag with `count = c > 1` it reads, for each page `0 … ceil((c − 1) / 4) − 1`, the
  two buckets and the stash of the overflow table. Since 0.4.4 a wallet does not run this
  lookup against a host: it downloads the tables whole (§17.2, §17.8), because the number of
  overflow pages it would read depends on its own tags (finding L-2).

### 17.2 Outgoing-tag index (SPEC-91)

Restore from seed (§7.5) needs a fifth database; live wallets do not query it. One table per
outgoing-tag epoch: the applied outputs of transfers whose `anchor_height` has
`floor(anchor_height / OTAG_EPOCH_BLOCKS)` equal to the slice.

```
slot (80 bytes) = otag_j(8) || count(1) || LE40(position) || cm_j(48) || orec_j(12) || 6 zero bytes
```

The slot carries `cm_j` because the record's pad is keyed on it (§7.5) and the note tree holds
`H_leaf(cm_j)`, not `cm_j`. Since 0.4.4 a restoring wallet downloads each epoch's main and
overflow tables whole and looks its tags up locally (SPEC-177): a lookup by private retrieval
would send a number of overflow queries that depends on its counter reuse, and the number of
epochs and counters it scans depends on its history. A bucket is four slots (320 bytes since 0.4; 256 in 0.3). Count, overflow, placement and
lookup are those of §17.1 with `kind` `0x03` (main) and `0x04` (overflow) and an 8-byte tag.

### 17.3 Path record (SPEC-93)

A path record serves the 64 positions of **group** `g = floor(pos / 64)`:

```
record (3,840 bytes) = leaf_{64g} || … || leaf_{64g+63}                     3,072: level-0 values, E_0 where not filled
                    || for l = 4 … 8: the three siblings of §6 at level l    720: increasing child index
                    || 48 zero bytes
```

The wallet finds its own leaf `H_leaf(cm)` in the group, rebuilds levels 1 to 3 from the 64
leaves, and levels 4 to 8 with the siblings, reaching the node at level 8: the root of a
subtree of 65,536 leaves. Levels 9 to 20 it builds from the completed subtree roots it
already holds. Records are sliced by the day in which their level-8 subtree completed. A
position in a subtree that is not complete uses the frontier fetch instead.

### 17.4 On-chain packages and mailbox entries (SPEC-92, SPEC-94)

**The bucket beside an on-chain package.** The package field of §7.1 begins with

```
pkg_bucket = the first PKG_BUCKET_BITS bits of H_bkt( ek_d || LE32(epoch) ),   epoch = floor(anchor_height / MAILBOX_EPOCH_BLOCKS)
```

as `LE16`: the leading bits of the mailbox bucket of §12.4 for the transfer's anchor epoch.
It is inside the hashed package field, so no relay can change it. A host files each on-chain
package under `(epoch, pkg_bucket)` and a light wallet fetches only its own bucket for the at
most two anchor epochs a block's transfers can have, in place of every package on chain.

*What it leaks (SPEC-108, stated precisely).* Let `b` be the width a package was written at
(below) and `A_e` the number of distinct addresses that receive on-chain packages in epoch
`e`. For each on-chain package an observer learns `b` bits of `H_bkt(ek_d || LE32(e))` of its
recipient, and nothing else about the recipient from the field. Consequences:

- *Linking inside an epoch.* Two packages of epoch `e` with different buckets go to different
  addresses, with certainty. Two with the same bucket go to the same address with probability
  about `2^b / A_e` larger than for a random pair; the field says nothing beyond that.
- *Testing a known address.* An observer who knows a full address (and so `ek_d`) computes its
  bucket for every epoch and rules out every package outside it: of the epoch's on-chain
  packages, only the `1 / 2^b` share in that bucket can be to the address, and among those it
  is one of about `A_e / 2^b` receiving addresses (the anonymity set). This repeats in every
  epoch in which the address receives, each time against a fresh bucket, so over `k` such
  epochs the observer can intersect `k` independent candidate sets; what the intersection
  reveals depends on other signals (timing, amounts are hidden), not on the field.
- *Across epochs* the buckets of one address are independent (the epoch is hashed in), so an
  observer without `ek_d` cannot link packages of different epochs by the field.
- Review R-26 asks for an anonymity set of at least `PKG_BUCKET_FLOOR` (64) addresses, so `b`
  must satisfy `2^b ≤ A_e / 64`. At the full width of 8 bits that needs 16,384 receiving
  addresses per epoch; below it the set is `A_e / 256`, as small as 1 on a small network.

**Wallet rule for a small network (SPEC-108).** A sender writes the bucket at a width `b` it
derives from the chain, and a receiver fetches every width, so the two need not agree:

```
P    = number of on-chain packages in transfers applied in the blocks of epoch e − 2
       (e the transfer's anchor epoch; P = 0 when e < 2)
b    = the largest b ≤ PKG_BUCKET_BITS with 2^b × PKG_BUCKET_FLOOR × PKG_PACKAGES_PER_ADDRESS ≤ P,
       or 0 if there is none
pkg_bucket = (the first b bits of the full PKG_BUCKET_BITS-bit bucket) followed by PKG_BUCKET_BITS − b zero bits
```

- Epoch `e − 2` is complete and more than `REORG_DEPTH_MAX` blocks deep whenever a transfer
  with anchor epoch `e` is made (`MAILBOX_EPOCH_BLOCKS > REORG_DEPTH_MAX`), so every wallet and
  host counts the same `P`. `P` counts packages, not addresses (addresses are hidden);
  `PKG_PACKAGES_PER_ADDRESS` (2) is the assumed number of on-chain packages per receiving
  address, so that the width gives at least 64 addresses per bucket when receiving addresses
  average at most two packages per epoch. When they average more, the set is smaller in that
  proportion: with `r` packages per address it is `P / (r × 2^b) ≥ 128 / r`.
- `b = 0` while `P < 128`: every package carries bucket 0, the field leaks nothing, and every
  wallet downloads every on-chain package of the epoch, which on such a network is at most a
  few hundred packages. The width rises one bit each time `P` doubles, up to
  `PKG_BUCKET_BITS` from `P = 32,768`.
- A receiving wallet fetches, per epoch, the `PKG_BUCKET_BITS + 1` buckets that are its own
  bucket's first `b` bits followed by zeros, for `b = 0` to `PKG_BUCKET_BITS` (fewer when they
  coincide), so it finds its packages whatever width each sender used and whatever count a
  host reports. The cost is the coarser buckets' packages, at most all of them when `b = 0`.
- A narrower bucket is a valid field: consensus requires only `pkg_bucket <
  2^PKG_BUCKET_BITS` and binds the field through `pkg_hash`. Nothing changes for nodes or
  circuits.

The field is two bytes whatever the width, so a release changes `PKG_BUCKET_BITS` without
changing the format; at the full width a wallet downloads about `9 / 2^PKG_BUCKET_BITS` of an
epoch's on-chain packages when every sender uses the full width, and up to all of them on a
small network.

**Entry.** A mailbox entry, and the entry a host forms for an on-chain package, is

```
entry = cm_j(48) || j(1) || LE40(position) || package          1,726 or 2,238 bytes
```

Host rule: an entry is accepted only after its transfer is applied, and only if
`H_leaf(cm_j)` is the leaf at `position`. A mailbox entry is filed under the bucket of §12.4
for the epoch of the block that applied it. With `cm_j`, `j` and the position the recipient
opens the package (§10.3) and fetches its path (§17.3).

### 17.5 Address records are one set (SPEC-95)

The short-address records of §12.3 form one database keyed by `locator`. It is never sliced
by epoch or day: a record has no height, an address is resolved long after it was written,
and the first-write rule (R-27) needs every earlier record at hand.

**Committed table (since 0.4.7, SPEC-196, models S-5).** The pair serves the set as one table
under a root, so that a wallet checks any answer it gets, real or cover, without the address's key.

- **Index.** A locator's index is the order of its first write: the table is append-only in
  locators. A record replaced under R-27 (the deletion token) keeps its index. `n` is the number of
  locators written. Indices `n … 2^ADDR_TREE_DEPTH − 1` are unused.
- **Entry** (`ADDR_ENTRY` = 3,270 bytes), what a DPF answer at index `i` returns:

  ```
  entry_i = locator(32) || LE16(len) || record(len) || zeros to ADDR_RECORD_MAX (2,468) || path_i(32 × ADDR_TREE_DEPTH)
  ```

  `len` is 0 at an unused index (locator and record all zero) and otherwise between 1,700 (no
  hosts) and 2,468. `path_i` is the siblings of `i`, level 0 first.
- **Tree.** `aleaf_i = H_aleaf(locator || record)` at a used index, 32 zero bytes at an unused one;
  `node = H_anode(level || left || right)`, `level` 1 to `ADDR_TREE_DEPTH` the level of the node
  made; `top_h` the node at level `ADDR_TREE_DEPTH`.
- **Locator chain.** `locs_h = H_alocs(locs_{h−16} || the locators appended since)`, from
  32 zero bytes at activation.
- **Root.** `aroot_h = H_aroot(LE32(h) || LE32(n_h) || top_h || locs_h)`, for the snapshot that
  serves the syncs at height `h` (`h ≡ 0 (mod SYNC_PERIOD_BLOCKS)`): the records the pair accepted
  before block `h`. **Each host of the pair publishes `aroot_h` and `n_h`**; the two MUST be equal,
  as their two DPF shares are evaluated over one table anyway. The root is a host statement, not a
  chain value: no node reads it.
- **What the wallet gets** (§17.8 item 2): from one host, the locators appended since its last
  sync (32 bytes each; a restore or a first sync takes the whole list); from **both** hosts
  `aroot_h` (32 bytes) and, **since 0.4.8 (SPEC-199, models S-7), the count `n_{h'}` at every
  boundary `h'` since its last sync** (`LE32`, 4 bytes each, oldest first, the last being `n_h`;
  one boundary for a wallet that missed none, every boundary from activation for a restore or a
  first sync). It rebuilds the chain one boundary at a time, as the hosts built it:
  `locs_{h'} = H_alocs(locs_{h'−16} || the locators with indices n_{h'−16} … n_{h'} − 1)`, from its
  own `locs` and `n` of its last sync, and holds the locator list, from which it reads the index of
  any short address's `H_loc(short)` locally. Only the current `aroot_h` is checked; it binds
  `locs_h`, and `locs_h` binds every earlier link and the split of the locators between boundaries
  (`H_alocs` collision resistance). A disagreement of the two roots or of any count, a count that
  falls, or counts that do not account for exactly the locators downloaded, is a host fault, with the
  one reaction of §17.8 item 3. (At 0.4.7 the text gave only `n_h`: a wallet that missed more than
  one period could not split the downloaded locators between the boundaries, and one hash over the
  whole delta is not `locs_h`.) The counts are the same bytes for every wallet with the same gap.
  `host_index.json` kind `addr-catch-up`.
- **Check of an answer at index `i`** (every one, real or cover, §17.8 item 3; none while
  `n_h = 0`, when no address query is sent, SPEC-200): length
  `ADDR_ENTRY`; `i < n_h`; `len` as above and zero padding; then `aleaf` folded with `path_i`
  by the bits of `i` to `top'`, and `H_aroot(LE32(h) || LE32(n_h) || top' || locs_h) = aroot_h`.
  One host corrupting its share changes the XOR of the two, and the result fails the fold unless
  that host finds a collision of `H_aleaf`, `H_anode` or `H_aroot` (32-byte outputs, so 128-bit
  collision resistance; the root is not in the binding set, §18.2, since no proof system reads it).

**Cost.** Per answer 802 bytes more than a padded record alone (the locator 32, `len` 2, the path
768): 3,270 bytes against 2,468; per sync each host returns two answers, so 1,604 bytes more per
host and 3,208 bytes more per sync (231 KB a day at 72 syncs). Per sync also `aroot_h` and `n_h`
from each host (72 bytes) and 32 bytes per locator written since the last sync; since 0.4.8 a
catch-up adds 4 bytes per further missed boundary from each host (8 bytes a boundary for the pair:
768 bytes at the 96-boundary limit of one sync, 576 bytes per missed day; a restore about 210 KB a
year of chain at 26,280 boundaries). A host recomputes
the paths of the changed indices per snapshot (`ADDR_TREE_DEPTH` hashes each) and its DPF XOR
grows by the same 32 % per answer. `host_index.json` kinds `addr-root` and `addr-answer`.

### 17.6 The private-retrieval DPF at 256-bit seeds (SPEC-142)

Since 0.4.4 (§17.8) hosts serve the path records of §17.3 and the address records of §17.5, and
since 0.4.5 the full incoming slots of the slot window (§17.8 item 3, SPEC-184, SPEC-185), by
two-server private information retrieval with a distributed point function (DPF); the slim
slices (live sync), the full incoming slices (restore), the outgoing tables, the package buckets and the mailbox buckets are downloaded whole
or in their fixed lists. **Assumption (SPEC-183): the two hosts of a pair do not collude.** If
they share their DPF keys they learn every index every wallet read, at once and from their logs
for every past query; nothing in the protocol detects it (§18.6 (A)). The DPF is the tree construction of Boyle, Gilboa and Ishai (BGI16, as
`yugen-pir` `docs/pir-selection.md` §3.1 builds it with the crate `dpf-fss` 0.6.1; the paper is not
in the reference folder and was not read for this specification). What a host logs is the
record-now-break-later target of retrieval: whoever later recovers a DPF key's seeds learns which
tags, paths and records a wallet read. `dpf-fss` uses 128-bit seeds and a Hirose PRG on AES-256,
which is category 1 by key search (`pir-selection.md`). 0.4 fixes the seeds at 256 bits and names
the length-doubling PRG (finding R-4 of the referee report: "λ = 256" is not a setting of that
crate):

```
G(s)      = H_dpf-prg(s)                       s: 32-byte seed; 66-byte output (§3.2)
          = s_L(32) || s_R(32) || t_L(1) || t_R(1)
t_L, t_R  = the low bit of byte 64 and of byte 65; the other bits are discarded
Convert(s) = H_dpf-out(s)                      32 bytes: the leaf output (256 bits, each selecting one record under early termination)
```

**Choice: SHAKE256 (framed), not AES-256.** One Keccak-f a tree node (36 bytes in, 66 out: one
block each way), the function every other part of Yugen already uses, its security a 256-bit-key
PRF assumption on SHAKE256 (to be verified against FIPS 202 for the capacity claim). An AES-256
PRG keyed by the seed (counter mode) is the alternative the referee names; it re-keys at every
node, and AES is a second primitive to review. Its server cost against the 128-bit design is not
established: task W-4 of the decision record re-measures E5 with this PRG (a DPF key is about
twice as long, by the record's estimate of 584 against 292 bytes). The DPF's correction words and
evaluation are BGI16's unchanged with `λ = 256`; Yugen fixes only `G` and `Convert`. A host or
wallet MAY implement another PRG only in a release that names it. Provenance: the PRG choice and
its framing are Original (the Ycash developers, 2026); the DPF construction is Published (BGI16,
from memory through `pir-selection.md`).

**The single-server lattice PIR fallback is off** until it is re-parameterised against the
level-5 lattice estimate (`pir-selection.md` "Consequence": its parameters are below ML-KEM-512).
Transport between wallets and hosts is the hybrid X25519 + ML-KEM-1024 of §17.7. `host_index.json`
kind `dpf-prg` fixes the split of `G(s)`, with seeds whose bytes 64 and 65 have high bits set.

### 17.7 The hybrid transport key (SPEC-151)

The channel between a wallet and a host (mailbox, private retrieval; steps 0.8 and 3.1) is keyed
by a hybrid key encapsulation: X25519 and ML-KEM-1024, combined so that the key stays secret if
either holds. The record layer and the handshake around it are the steps' own; this section
fixes the key, which is what a record-now-break-later attacker targets. The recipient (the host,
or a wallet receiving from a host) publishes an ML-KEM-1024 encapsulation key `ek` and an X25519
public key `pk_X`. The sender:

```
(ct_M, ss_M) = ML-KEM-1024.Encaps(ek)              FIPS 203; ek passes the check of §10.2 first
e            = 32 fresh random bytes                X25519 private key, clamped as RFC 7748 §5
ct_X         = X25519(e, 9)                         the sender's ephemeral public key (RFC 7748 §6.1)
ss_X         = X25519(e, pk_X)                      refuse if all 32 bytes are zero (RFC 7748 §6.1)
K            = H_transport-kem( ss_M(32) || ss_X(32) || ct_M(1568) || ct_X(32) || pk_X(32) )
```

sends `ct_M || ct_X` (1,600 bytes), and both sides key the channel with `K` (32 bytes). The
recipient decapsulates `ct_M` with its decapsulation key, computes `ss_X = X25519(sk_X, ct_X)`,
refuses an all-zero `ss_X`, and recomputes `K`. The combiner absorbs both shared secrets and both
ciphertexts and the recipient's X25519 key, so `K` is a function of the whole exchange: neither
ciphertext can be replaced without changing `K`, and the ML-KEM ciphertext is bound by the
combiner rather than by a property of ML-KEM. One framed SHAKE256 call of a fixed 1,696-byte body
under its own identifier (`0x93`, §3.2) separates it from every other call (§3.3). `e` and the
ML-KEM coins are fresh for every exchange and never derived from wallet keys. **When the
recipient is a wallet (SPEC-178, finding L-3), its `ek`, its decapsulation key, `pk_X` and `sk_X`
are generated fresh for every session from the wallet's random source, never derived from wallet
keys or the seed, and erased when the session ends**: a long-lived wallet key would let a host link
every session of one wallet, which undoes §17.8. A host's keys may be long-lived.
`package.json` kinds `transport-key` (the ML-KEM-1024 part cross-checked by
`check_kem_aead.py`) and `transport-key-reject` (an all-zero `ss_X`) fix it.

Provenance: X25519 is Published (RFC 7748, not in the reference folder: from memory); ML-KEM-1024
is Published (FIPS 203, not in the folder; the reference passes NIST's ACVP vectors). Combining a
KEM pair by hashing both secrets with both ciphertexts is the established form of a hybrid KEM
combiner (from memory; the X-Wing construction, which omits the ML-KEM ciphertext by an argument
about ML-KEM, is not in the folder and was not read); the choice to keep `ct_M` in the hash, the
body layout and the identifier are Original (the Ycash developers, 2026), unreviewed.

### 17.8 Fixed retrieval pattern (SPEC-177)

Private retrieval hides which record a query reads, not how many queries a wallet sends, when,
or what it downloads. Before 0.4.4 all three depended on the wallet's activity (finding L-2 of
`yugen-proofs` `docs/privacy-elsewhere-review.md`, earlier R-25): overflow pages were read only
for a tag paid more than once, path records only for notes received, and request and counter
scans ran as long as a wallet's history. This section is normative for wallets. The requirement:
**the sequence of a wallet's messages to each host (their number, kinds, sizes and times) is the
same whether or not the wallet was paid, paid more than once, or sent**, given its sync schedule.

1. **Times.** A wallet syncs once for every `SYNC_PERIOD_BLOCKS` (16) blocks of its chain, since
   0.4.5 at the blocks of height `h ≡ 0 (mod SYNC_PERIOD_BLOCKS)` (one phase for every wallet, so
   the phase does not link a wallet's sessions; the models' note on sync phase, SPEC-188), at a
   delay after the block drawn uniformly from 0 to 60 seconds afresh each time; opening the app
   does not trigger a sync. A wallet that was offline syncs at its next scheduled time and covers
   every slice since its last sync, in the same message pattern as below repeated once for each
   period missed, at most 96 periods in one sync and the rest in following syncs.
2. **Downloads.** Each sync downloads, whatever the wallet holds: every slim slice (§17.1, since
   0.4.5; the full slices at 0.4.4) completed since the last sync and the open slice's slim entries
   since the last sync, with `H_slim` of each completed slim slice from the other host; the package
   buckets of §17.4 for every epoch since the last sync (the fixed list of `PKG_BUCKET_BITS + 1`
   buckets per epoch and per listed key); the mailbox buckets of §12.4 likewise. **Since 0.4.5
   (SPEC-190, models P-3)** the bucket lists of exactly `SYNC_ADDR_SLOTS` (4) keys are fetched per
   epoch: the wallet's receiving addresses of the epoch first, in a fixed order, then cover
   encapsulation keys drawn afresh per epoch for the rest. A wallet with more receiving addresses
   in an epoch rotates the excess to the following epochs (their packages wait) or receives on
   chain only for at most `SYNC_ADDR_SLOTS` addresses an epoch; at 0.4.4 the count of lists grew
   with the addresses held and revealed it. A restore fetches the same fixed count for every epoch
   from activation. `host_index.json` kind `addr-slots`. Then the completed subtree roots and the
   frontier, and since 0.4.7 (SPEC-196) the locators appended since the last sync from one host,
   and `aroot_h` from both, with, since 0.4.8 (SPEC-199, models S-7), the count `n` at every
   boundary since the last sync from both (4 bytes each a host; a wallet that missed `k` periods
   gets `k` counts, the last `n_h`), compared like the roots (§17.5). A catch-up repeating item 1's
   pattern per missed period thus gets per missed boundary the count it needs to rebuild `locs`. A wallet with no request still downloads the slim slices.
3. **Queries.** Each sync sends exactly `SYNC_PATH_QUERIES` (8) path-record queries (§17.3) and
   exactly `SYNC_ADDR_QUERIES` (2) address-record queries (§17.5) to each host, real or cover:
   the oldest pending indices, duplicates merged, then cover queries for the rest. A cover query
   is a DPF key pair for an index drawn uniformly from the used part of the table, since 0.4.8
   (SPEC-200, models S-8) `[0, n_h)` (a 64-bit uniform draw reduced mod `n_h`, bias below
   `2^-40`; an index at or above `n_h` fails the check of §17.5, so a draw from all `2^24` would
   fail almost always), sent and answered like a real one, and its answer **checked like a real one** and then discarded. **Every answer checked
   (since 0.4.6, SPEC-192, models S-1).** A wallet checks every retrieval answer of a session, real
   or cover, by one rule per kind: a slot answer against the slim entry at its index (§17.1), a
   path answer against the downloaded completed subtree roots (§17.3), an address answer against
   the pair's address root `aroot_h` with its path (§17.5; since 0.4.7, SPEC-196, models S-5: at
   0.4.6 an address answer was checked for format only, so a host colluding with a payee could
   corrupt a real answer, have it retried silently, and learn from the payment's stall whether the
   session was the payer's). **No answer of any kind is exempt.** After its check, a real address
   answer whose locator is the need's and whose record fails the client rule of §12.3 (it does not
   decrypt or hash to the short address) holds a record **both hosts committed to**, the same bytes
   for every wallet: the owner's own write is bad. The need is closed, not retried, and the wallet
   shows the address as having an invalid record; nothing is sent, and the freed query is a cover
   query from the next sync on, so no host sees a reaction. (A real answer whose locator is not the
   need's fails like any other: a pair serving one inconsistent snapshot is a fault of both,
   excluded by §18.6 (A).) A failure of the per-kind check on
   any answer, of any kind, real or cover, is handled
   identically: one fault report, sent as a post of item 6 after the session, and the next sync
   with the other host; the reaction's content and time do not depend on which answer failed or
   whether its query was real. Otherwise a host that corrupts one answer reads off from the
   reaction whether that query was real (the models' trace: a fault report sent only for a real
   slot query). `host_index.json` kinds `answer-checks` (real and cover slot answers, a corrupted
   real and a corrupted cover answer, one reaction) and `answer-reaction` (slot, path and address
   answers, real and cover). **While `n_h = 0`** (from activation until the first address record; SPEC-200)
   a wallet sends **no** address query, real or cover, to either host, and there is no address
   check; no real address need can have an index then (no locator is listed). Every wallet does
   the same at the same heights, so the missing queries reveal nothing; from the first snapshot
   with `n_h ≥ 1` every wallet sends exactly `SYNC_ADDR_QUERIES`. `host_index.json` kind
   `addr-cover-range` (`n_h` 0, 1, 5, 9 and 1,000,003). Needs beyond the count wait for later syncs (`host_index.json` kind
   `sync-queries`: `none`, `one`, duplicates merged, exactly full, over full and carried).
   **Order within a session (SPEC-188, models P-1).** A sync sends all its queries first, at the
   start of the session, in the order path, address, slot queries, then bucket lists, then the
   downloads of item 2; every query is for a need pending when the session began. Needs found while
   the session's downloads are processed (a payment found in a package, a slim entry matched) wait
   for the next sync. No message of a session is sent at a time or with content that depends on
   what an earlier message of the session returned. This holds for path, address and slot queries
   alike, and for restores. `host_index.json` kind `sync-order`.

   **Backlog (SPEC-191, models P-5).** Needs are served oldest first (slot needs in turn by
   request, below); the backlog has no bound, and is never visible to a host. A need behind a
   backlog of `B` older needs of its kind waits `ceil((B + 1) / count)` syncs, `16 ×` that in
   blocks (`count` 8 for paths, so `ceil((B + 1) / 8)`; 2 for addresses; 4 for slots), plus one
   sync for a need found during a session. A wallet shows a note as pending until its path
   arrives, and warns before making or accepting a payment whose request expires before the wait
   ends: with both counted in syncs from now, it warns when `expiry < wait` and not at equality
   (SPEC-195: at `expiry = wait` the need is served in the last sync before the expiry), since a
   late payment to a request is observable by its payee. **A wallet MUST NOT raise its own
   query counts or sync rate:** the counts are network-wide, and a wallet with a different count is
   distinguishable by every host; `SYNC_PATH_QUERIES` is set at step 1.10 above the distinct path
   groups per period of the heaviest expected receiving wallet. `host_index.json` kind
   `backlog-delay`.

   A path need arises when a note is received in a complete subtree; an address need when the user
   pays a short address, whose payment then waits for the next sync with a free address query.

   **Slot queries (since 0.4.5; SPEC-184 to SPEC-186).** Each sync also sends exactly
   `SYNC_SLOT_QUERIES` (4) slot queries to each host of the pair, real or cover. A slot need arises
   for each slim entry that matches one of the wallet's requests.
   - **Domain (SPEC-185, referee M-1).** The DPF database of a sync on day `t` is one fixed
     window: the full slots of the `SLOT_WINDOW_SLICES` (9) slices `t − 8 … t` (from activation's
     slice if fewer), concatenated in slice order and in position order within a slice, indexed
     by global position in that concatenation (`index = sizes of the earlier slices of the window
     + offset in the slice`). Real and cover queries draw their index in that one database, so a
     query does not tell a host which day the wallet was paid. Nine slices are the scan window of
     §9.3 (`D − 1 … D + 7`): every match a live wallet finds lies in it. Not a per-day database
     (it names the day) and not all history (host cost without bound). `host_index.json` kind
     `slot-window`.
   - **Carry queue (SPEC-186, referee M-2).** Needs beyond the count are carried. The queue is
     served by request in turn: requests in the order of their oldest pending match, one match of
     each per round, oldest first within a request, until the count is spent; duplicates merged.
     So the flooded request takes one slot in each round of the turn, so at most
     `ceil(SYNC_SLOT_QUERIES / (R + 1))` (`ceil(4 / (R + 1))`) a sync with `R` other requests
     pending; the others get the rest (at most `SYNC_SLOT_QUERIES − 1` (3), fewer when `R ≤ 2`:
     two at `R` = 1 or 2 while each has two matches or more), and each one's oldest match waits at
     most `ceil(R / (SYNC_SLOT_QUERIES − 1))` (`ceil(R / 3)`) syncs, against
     `ceil(R / SYNC_SLOT_QUERIES)` without the flood (SPEC-194, models S-3: one sync more at `R` = 4
     and 6; SPEC-197, models S-6: the slots a sync per round). When the others have fewer matches
     than rounds, the flood takes the spare slots. The flood delays other requests only through
     the slot it takes in each round. `host_index.json` kind `flood-rounds`. A request whose pending matches
     exceed `SLOT_FLOOD_BOUND` (16) is shown to the user as **flooded** (a holder of its `k` is
     posting matching outputs). A match whose slice leaves the window before it is served is
     dropped from the queue and its request flagged; the wallet recovers it **only by a full
     restore** (item 4, every slice from activation, the transcript of any restore), never by a
     restore of the slices that held it and never by a query outside the window (SPEC-193, models
     S-2: a partial restore of chosen slices is a transcript no other wallet sends, and tells a host
     the wallet was flooded; with a holder of `k`, it links the request to the wallet's sessions).
     **Cost:** bandwidth, for a flooded wallet only: the full 60-byte slots of every slice since
     activation, about 1.19 GB a day of chain at full blocks and 1.38 MB a day at ten transfers a
     block, plus the path queries of item 4. `host_index.json` kinds `flood-wait` and
     `flood-recovery`. The flood costs the attacker a fee per
     output, and no fake is credited (§9.3). `host_index.json` kinds `slot-queries` (none, one,
     duplicates merged, over full and carried, two requests in turn, "flooded request does not
     delay another") and `slot-flood` (a holder of `k` posting matching tags with wrong `cm`: each
     matches, none is credited).
   - **Spending delay of a carried payment (referee m-1).** A match is found while sync `s − 1`'s
     slim slice is processed and so is queried from sync `s` on (order rule above). A match served
     in sync `s` gets its path query from sync `s + 1` on (§17.3; subject to the path count). With `n` pending matches
     of one request and no other request pending, the last is fetched `ceil(n / 4) − 1` syncs late
     and is spendable no earlier than `(ceil(n / 4) + 1) × SYNC_PERIOD_BLOCKS` blocks after its
     first sync; with `R` requests pending each gets at least one slot per sync while `R ≤ 4`. A
     host sees the same transcript either way; the residual is behavioural (§18.6 (D)). A wallet
     that expects more than `4 × 72` = 288 request payments a day falls behind by design; it
     uses static addresses for that load.
4. **Restore.** A restore downloads every incoming slice as **full 60-byte slots** (not the slim
   layer, and with no slot queries: SPEC-184, referee M-3) and every outgoing table (§17.2) from
   activation whole, and then sends path queries in the fixed count of item 3 over as many syncs
   as its notes need; what a host sees is a restore of a chain of a given length, the same for
   every wallet.
5. **Sessions.** Each sync is one session with fresh transport keys (§17.7, SPEC-178); a wallet
   SHOULD reach hosts through an anonymising transport, without which a host links a wallet's
   sessions by network address (stated in §18.6 (D)).
6. **Posts outside the pattern (SPEC-189, models P-2 and P-4).** Mailbox entries (§17.4),
   address-record writes (§12.3) and transfer broadcasts are never sent in a sync session. Each is
   sent in a session of its own, with fresh transport keys (§17.7), at a height drawn uniformly
   from the `SYNC_PERIOD_BLOCKS` blocks after it is ready, independently of the sync schedule, and
   **over an anonymising transport (MUST for these sessions)**: a transport under which the host
   receiving the post, alone or with the wallet's sync hosts, cannot learn a network identity that
   links the post to the wallet's sync sessions or to its other posts. A host then learns that some
   wallet posted, not which. Cover posts cannot replace this: a host accepts an entry only for an
   applied transfer, so a cover entry is recognisable. **A wallet without such a transport loses
   this property:** its posts are linked to its syncs by network address, so a host that is also a
   mailbox host learns when it sent (§18.6 (F)). `host_index.json` kind `post-session`.

**Cost.** Per sync and per host, a wallet uploads 14 DPF keys since 0.4.5 (10 at 0.4.4; about 584
bytes each at 256-bit seeds, the decision record's estimate of §17.6: about 8.2 KB) and downloads
8 path records (30.7 KB), 2 address entries (6,540 bytes since 0.4.7: record, locator and path, §17.5) and 4 slot shares (240 bytes), and the address root
and count (36 bytes; 4 bytes more per further missed boundary since 0.4.8) and the new locators (32 bytes each, from one host); every 16 blocks whatever it needs, against 0 to 10 queries before. For
`N_p` path records and `N_a` address records a host evaluates, per sync of each wallet, 8 DPF trees
over `N_p` leaves and 2 over `N_a` leaves and XORs `8 × N_p × 3,840 + 2 × N_a × L_a` bytes (`L_a`
the entry length of §17.5, `ADDR_ENTRY` = 3,270 bytes since 0.4.7); since 0.4.5 also 4 DPF trees over the slot window's `N_w` slots
(9 days of outputs: about 179 million at full blocks, under `2^28`) and XORs `4 × N_w × 60` bytes,
about 10.7 GB an evaluation at full blocks, about 0.54 core-seconds a query a host (scaled at
0.05 core-s/GB from `yugen-pir` `pir-selection.md` table 1, measured there at 128-bit seeds; to be
re-measured at 256-bit seeds by task W-4), so about 155 core-seconds a wallet a day a host. Per day (72 syncs) a wallet makes 1,008 queries to each host (720 at 0.4.4).

**Incoming-payment traffic per wallet per day (SPEC-184, referee m-3).** Recomputed from the
constants above: `N` outputs a day (23,040 at ten transfers a block; 17,240 × 1,152 = 19,860,480
at full blocks), 72 syncs, two hosts, 584-byte DPF keys (an upper bound for the window domain),
60-byte answers, one 32-byte `H_slim` a completed slice. Other traffic (path and address queries,
packages, mailbox) is unchanged and not counted.

| | 0.4.4 (full slices) | 0.4.5 download | 0.4.5 upload | 0.4.5 total | saving |
|---|---|---|---|---|---|
| ten transfers a block | 1,382,400 B (1.38 MB) | 322,560 slim + 34,560 slot answers + 32 = 357,152 B | 4 × 2 × 584 × 72 = 336,384 B | 693,536 B (0.69 MB) | 1.99× |
| full blocks | 1,191,628,800 B (1.19 GB) | 278,046,720 + 34,560 + 32 = 278,081,312 B | 336,384 B | 278,417,696 B (278 MB) | 4.28× |

At ten transfers a block the slot-query upload is about as large as the slim slice itself; at
full blocks it is negligible. A restore is unchanged (full slots, item 4). Constants `SYNC_PERIOD_BLOCKS`, `SYNC_PATH_QUERIES`
and `SYNC_ADDR_QUERIES` are provisional (step 1.10); raising a count costs proportionally more
server work and lowers the delay of a need. **Models check owed:** two wallets, one paid and one
not (one paid twice, one once; one sending, one not; since 0.4.5 also one paid
`SYNC_SLOT_QUERIES + 1` times in a sync, one paid once), produce identical message transcripts to
each host under this section (an indistinguishability check for `yugen-models`, listed for the models
team).

## 18. Security profile (SPEC-143)

This section states the security level of each goal, as the lead agent decided it (profile Y of
`yugen-proofs` `docs/decision-security-profile.md` revision 2, with the corrections of
`docs/security-profile-referee.md`), open to the lead architect's review. It is normative in what
it requires of the other sections and informative in its labels. Levels are named in NIST's terms.
**Verified against the documents for 0.4's review (SPEC-155), both in the reference folder:**
[CFP] NIST, *Submission Requirements and Evaluation Criteria for the Post-Quantum Cryptography
Standardization Process* (December 2016), §4.A.5 "Security Strength Categories" (begins p. 15;
the list of the five categories pp. 16 and 17): categories 1, 3 and 5 are key search on a block
cipher with a 128-, 192- and 256-bit key (e.g. AES128, AES192, AES 256), categories 2 and 4
collision search on a 256-bit hash function (e.g. SHA256/SHA3-256, p. 16) and on a 384-bit hash
function (e.g. SHA384/SHA3-384, p. 17); the gate counts by which NIST compares them are in the
table on p. 18 (for example `2^143` classical gates for AES 128 and `2^210` for SHA3-384
collisions). [FIPS204] NIST FIPS 204, *Module-Lattice-Based Digital Signature Standard* (August
13, 2024), Appendix D.1 (printed page 54, page 64 of the PDF): the increase of `μ` from 384 to 512
bits "corrects a security flaw that appeared in the third-round submission, where a collision
attack against SHAKE256 with a 384-bit output would make it so that parameters targeting NIST
security strength category 5 could only meet category 4" (quoted). Both say what this section
uses them for: a 384-bit output of SHAKE256 is a collision target at category 4, not 5.
(Versions 0.4 before this review used them as the decision record and the referee report quoted
them.) **No single category is given to the whole profile**: its weakest goal is soundness at
category 1 (claimed on attack cost, with the proven bounds and their conditions beside it: §18.1,
"How category 1 soundness is claimed"), and that label alone would hide where the higher levels are.

### 18.1 The levels, goal by goal

| Goal | Level (honest label) | Mechanism | Where |
|---|---|---|---|
| (P) privacy and long-lived secrets | **category 5**, conditional on the seed carrying 256 bits (SPEC-138) and on the honest-verifier zero knowledge of both leaf proofs (`ε_hvzk`, open in both systems); zero knowledge statistical | ML-KEM-1024 for packages and addresses; 256-bit keys, PRFs and seeds; leaf and proof salts from a `2^-128` target over `Q = 2^37` lifetime proofs (A-9, A-10) | §4, §10, §12, A-9, A-10 |
| (L) liveness and retrieval | as (P) | the DPF at 256-bit seeds with a named PRG (§17.6); transport between wallets and hosts the hybrid X25519 + ML-KEM-1024 with the key combiner of §17.7 (normative for steps 0.8 and 3.1); the single-server lattice PIR off until re-parameterised | §17.6 |
| (B) binding of the statement | **category 4** (collision search on a 384-bit output) for every digest whose collision is offline: `cm`, `nkc`, the note tree, the exit registry, `rho`, the transfer hash | SHAKE256 read to 48 bytes (§3.1); FIPS-standard only by default (`TREE_HASH`, §6) | §3, §5, §6, §7.3, §13.1.4 |
| (A) spend authorisation | **against anyone outside the wallet's devices, a spend is guarded by 256-bit wallet secrets** (`salt_d`, `rk_d` through `rkh_d`, and for outsiders `nk_d`: category 5 by key search), whatever Falcon's level; **against a compromised proving device, Falcon-512 alone stands: category 1, and the attack (key recovery from `pk`, or forgery) is offline and permanent**, for every address of the account (one Falcon key per account, SPEC-5) | Falcon-512, scheme `0x01`, behind the hidden, salted key hash `sig_d`; Falcon-1024 fully specified as scheme `0x02` (§19), not enabled; recovery mode (hash only, `rk_d`) the specified hedge | §4.4, §5.1, §11.5, §19 |
| (S) proof soundness | **category 1 in each of the two proof systems, claimed on attack cost** ([CFP] §4.A.5), with the proven bounds beside it (below: quantum `2^69.58` / `2^70.45` queries against `2^64`, classical 114.74 bits against 128, each for a tree of proofs only under the recursion heuristic C2 and the open obligations listed there); the pair is not a higher category against a generic attacker (two searches on one statement cost about one bit more than one) | the certified rows of Appendix A, unchanged, with query counts, rate, salts, digest length, Merkle hash and field kept as row parameters (A-3) so that a higher level is a release, not a redesign; after SPEC-135 every non-canary statement is fresh, so a generic forgery must be found inside its anchor window. Two qualifications (SPEC-147, SPEC-155, SPEC-160): a miner who withholds blocks or wins a reorganisation (§7.3) mines a forgery after the honest chain has passed the window, so the window is **at most `ANCHOR_WINDOW + REORG_DEPTH_MAX − 1` = 194 honest blocks** for such a miner (95 for everyone else), at the cost of out-mining the honest network over the replaced stretch; the forgery must still be computed after its anchor block exists, so every non-canary statement stays fresh and the soundness argument stands with 194 blocks of online search in place of 95: the work a generic forgery needs (the rows' level) is unchanged, and the time in which it must be done is about twice as long, which about halves the parallelism such a miner needs to finish in time; and the 32-byte statement layer has one precomputable side (§15.3), which keeps it in the same `2^128` class, not below it | Appendix A, §7.3, §15.3 |

**How category 1 soundness is claimed (SPEC-175; plan decision SQ-54, the lead architect's ruling
of 2026-11-19, "Keep 256-bit, state both").** The transcript digests stay 32 bytes. Category 1 is
claimed **on attack cost**, as [CFP] §4.A.5 defines the categories (p. 16, item 1: any attack that
breaks the security definition must require resources comparable to or greater than key search on
a block cipher with a 128-bit key; p. 17: with respect to every metric NIST deems relevant; p. 18:
a parameter set meeting a higher category meets the lower ones; Published, re-read for 0.4,
SPEC-155). A generic collision of a 32-byte transcript digest (Keccak-256 in system A; SHA-256
keys and BLAKE3 `derive_key` leaves and nodes in system B's category 1 row; A.3) costs about
`2^128` hash calls classically (NIST's category 2 benchmark) and about `2^85` quantum, and does
**not by itself forge a proof**: it lets a prover choose between two openings, where a forgery
needs a choice about `1 / eps` wide. The cheapest attack the calculator's referee found is grinding
the weakest round: about `2^157.0` to `2^158.8` hash calls by row classically, about `2^78.5`
quantum iterations (`yugen-proofs` `docs/rev10-referee.md`, §4 and §7 item 3; Original, the Ycash
developers, 2026, an attack estimate, not a theorem). **The proven bounds, stated beside the claim**
(`yugen-proofs` `docs/decision-qrom-counting.md` §7, amendment 1, revision 10.1 at `2a00109`, §7.2
and §7.3; one output tree of `MAX_TREE_PROOFS` = 20,000 proofs; at the estimated `c′`, marked (E)
there until task T-1 reports it):

| Measure | System A | System B | Target |
|---|---|---|---|
| quantum: the tree's whole QROM bound ([SG26] Theorem 6.6 (2), every term) stays below 1/2 up to | `2^69.58` queries (+5.58) | `2^70.45` queries (+6.45) | `2^64` |
| classical: proven level of the tree | 114.74 bits (leaves; 114.81 at the nodes) | 114.74 bits | 128: short by 13.26 (13.18 at A's nodes) |

The classical shortfall is entirely the hash term `c′ (t + k_q)^2 / 2^(8b)` of [SG26] Theorem 6.6
(2) (p. 58) taken per proof and summed over the tree; the IOP term meets 128 at every row. It is a
looseness of the reduction, not a known attack. The figure 126.6 that earlier documents gave (the
term taken once for the tree, with the constant of another theorem) is **withdrawn**. Under Theorem
TE of `yugen-proofs` `docs/lemma-tree-extraction.md` (Original, the Ycash developers, 2026;
refereed 2026-11-19 in `docs/tree-extraction-referee.md`: pass with conditions) the hash part is
taken once for the tree, 121.89 bits; the calculator keeps 114.74 until the referee's conditions are
applied. A proven classical 128 needs 288-bit digests under the theorem as stated (record §7.4
(b)); the ruling rejects that cost.

**What "proven" rests on; no tree figure is an unconditional theorem.** Every figure called proven
above is proven in the random-oracle model (classical) or the quantum random-oracle model under:
the modelling assumptions MA-1 and MA-2′ (the transcript hashes, and system B's BLAKE3 `derive_key`
leaves and nodes, as one random oracle in four disjoint parts); **the recursion heuristic C2** (a
proof accepted by the verifier inside a circuit is accepted by the native verifier against the
oracle; no random-oracle proof covers it, as for every recursive proof system built on hashes); the
open obligations K-A and K-B (round-by-round **knowledge** soundness of both IOPs outside the
openings); Theorem D of `docs/lemma-d-duplicate-openings.md` (system B's repeated openings; refereed,
pass with conditions); [SG26] Theorem 6.6 (2), a preprint; Theorem TE, refereed with conditions;
`c′` and `k_q` as estimates until task T-1; one output tree (`attempts = 1`, R10-10); and, for the
candidate rows of A.2, the preprint DKT26. The quantum figures rest in addition on [SG26] Theorem
I.16 (1) and on Lemma QC, the referee's continuation lemma (`tree-extraction-referee.md` §3.2;
Original as far as checked by the referee, not yet refereed). So **each figure for a tree of proofs
holds under C2 and the open obligations listed, and under none of them unconditionally**; only the
root proof, or a tree whose every proof is published, is free of C2. Sources: the record's §7.3
("What 'proven' rests on", finding R10-2) and §7.2, `rev10-referee.md`, and `tree-extraction-referee.md`
§0, "What may honestly be said today" (the referee's statements (i) and (ii)). `yugen-proofs`
`docs/what-is-proven.md` did not exist at `e6a2d23`, when this was written; when it does, this
paragraph is checked against it. Every number here is taken from those documents, not recomputed.

**What the outflow caps give, stated plainly.** The gross cap `K` a window, the fee budget `Kf`
and the ratchet (§13.3.5, §13.3.6) limit the **rate** at which value can leave the pool, **not the
total**. If both proof systems are broken, or a collision of the binding set is found, and the
attacker claims no canary, counterfeit notes are indistinguishable from honest ones and can drain
the whole pool at `K + Kf` a window (withdrawals and the fee excess within `K`, the base fee
income collected as miner or host within `Kf`, SPEC-167; `1.25 K`, 3,281.25 YEC at `RATCHET_C0`, at the provisional values; SPEC-161, model
finding O-6: 0.4 wrote `K`), until people notice and the miners pause the pool (§13.3.7) or a release freezes it
(§13.3.8). Nothing detects such an attacker automatically; the canaries (§13.2) detect only one
that chooses to claim. (S) and (B) differ in **when** an attack can be prepared and whether it can
be repaired, not in how much it can take: a soundness forgery must be found online, after its
anchor block exists and within 194 honest blocks of it at most (§7.3, SPEC-160), and a release can raise the rows; a binding collision can be searched for offline
before the colliding note is made, and a note already in the tree keeps its digest length for
good (a raise is a pool migration). That is why binding is above soundness in this profile.

**What is not covered by any of these levels**: `ε_hvzk` of both systems (open); timing and
network metadata; the wider Ycash system's transparent and vault addresses (FN-DSA-512,
SLH-DSA-SHA2-128s: category 1 by name), which bound every coin entering or leaving through them.

### 18.2 The binding set (SPEC-133)

A digest needs collision resistance at the profile's binding level when its collision gives a
true statement that both systems prove (so the second system does not help) **and** both
colliding inputs can be chosen before the colliding value is used (so the anchor window does not
help). Classification (the decision record's §2.2, corrected by the referee report §2.3; Original,
the Ycash developers, 2026, unreviewed):

| Digest | Who chooses both inputs | A collision gives | Length |
|---|---|---|---|
| `cm` | the note's creator | one commitment opened at two values: inflation | **48** |
| `nkc` | the address owner | two `nk_d` behind one `nkc_d`: two nullifiers for one note | **48** |
| note-tree `leaf`, nodes, empty roots, `anchor_root` | anyone appending notes | a path for a commitment never appended | **48** |
| `reg-leaf`, `reg-node`, `reg-empty`, `reg_root` | tag owners (they grind `rk_d`) | a false non-membership in mode 1; one collision `(lo, hi) = (0…01, ff…fe)` is universal | **48** |
| `rho` | a sender, through a dummy spend's free `dx` | one commitment at two positions with one nullifier (R-2, §5.4) | **48**, and the credit-once rule |
| transfer hash | an online host that builds what an offline signer signs (split custody) | a signature on one transfer valid for another (R-3) | **48** |
| `lpi`, `bundle-list`, `bundle-kids`, `bundle-node`, `bstmt`; system A's `E_A(pi)` and its Keccak-256 wrappers | the bundler (or, for `E_A`, a leaf prover) | proofs for one input, the other published | **32** (SPEC-147): one colliding input must be fresh (the published statement, after SPEC-135), the other can be precomputed (the proven side is checked against nothing on chain); with `2^k` stored the online work is `2^(256−k)`, so `2^128` stored and `2^128` online at the balance point: the `2^128` class of the category 1 soundness these digests sit beside. For a system A canary claim both sides are constants and an `E_A` collision fires that claim wholly offline at `2^128`: a break of system A's transport only, answered by the pause it triggers (§13.2.1). System A's proofs carry a 32-byte public input, so a 48-byte `bstmt` would buy nothing in A (A.1) |
| `nf`, `auth`, `sig`, `sig-1024`, `rid`, `rcm`, short address, `proof`, `exit`, `exit-tag`, `tout`, `pkg` | the owner, or keyed by a secret, or a second-preimage case | the owner's own value twice, or a second preimage of a target | **32** |
| `dep-sig` (`dep_sighash`, §15.5) | in split custody (R-3's case), the online host that builds a deposit for an offline transparent signer: it chooses both the transfer the signer is shown and the one published | a transparent signature on one deposit valid for another | **32** (SPEC-155): its body holds the whole 48-byte transfer hash, but its output is 32 bytes, so the host's collision search is the `2^128` class of a 256-bit digest, not the transfer hash's `2^192`. Acceptable because the digest is what a transparent signature signs, and every coin a deposit spends is guarded by its transparent scheme at category 1 or below (§18.1, "not covered": FN-DSA-512, SLH-DSA-SHA2-128s and the classical scripts): the digest is at the level of what signs it. Carrying 48 bytes would need the script interpreter to sign a 48-byte digest in place of its 32-byte signature hash, a change to the node lines' script rules outside Yugen, for no gain over that level |

The circuit cost (Keccak-f a transfer) is +40 in both shapes (T1: two a node; T1b: twice the
levels); `cm`, `nf`, `nkc`, `rho`, `leaf` keep their permutation counts (§3.3). The sponge behind
the 48-byte outputs is SHAKE256 (capacity 512; its 192-bit collision claim at a 384-bit output is
**to be verified against FIPS 202**).

### 18.3 What the two systems share

The pair protects against a non-generic failure of one system: an error in one system's proof or
implementation, a conjecture of one failing, a structural attack on one system's Merkle hash
(Keccak-256 in A; BLAKE3 in its `derive_key` mode in B's category 1 row, SHA-256 in B's other build, A.3) or field construction. It does not protect against a failure of
what both rest on: this specification and its binding digests (§18.2); Falcon (both verify one
signature); the compilation theorem ([SG26] Theorem 6.6) and the project's tree accounting (one
calculator, `yugen-proofs/soundness`, certifies both rows); Reed–Solomon unique-decoding
proximity (BCIKS20, as the record cites it) under both soundness proofs; the SHAKE256 stream of
both spBCS transcripts (A.3), so a structural break of Keccak's pseudorandomness reaches both; and
the generic terms of a 256-bit challenge field (different constructions, same size). System A's
32-byte public input (A.1) is **A's own part, not a shared one**: system B absorbs the 44 words of
`E_B(pi)` directly (A.2), so a collision of `E_A` fools system A only.

### 18.4 Salts from the zero-knowledge target (SPEC-141)

The salts are row fields (A-3), set from the target `2^-128` for the salt terms of [SG26] Theorem
6.6 (3) over the lifetime proof count `Q = 2^37` (at profile Y's capacity one system makes about
2^22.3 leaf proofs a day, 2^36.4 in fifty years; the referee report §4, computed with the
calculator revision 7's functions). Floors at `Q = 2^37`: leaf salt 79 bytes (system A and system
B); proof salt 74 bytes against `2^256` work per unit of advantage and 78 bytes against [CFP]'s
`2^272` gates. **Chosen: system A's leaf salts 80 bytes (whole 8-byte words), system B's 96 bytes
(whole 32-byte field elements), the proof salt 80 bytes** (A-9, A-10). The work-over-advantage
reading of the proof-salt term (`t / ε = 2^(4 b_s − 2 − log Q)`, independent of `t`) is the
decision record's (§2.1, O-52 there; Original, the Ycash developers, 2026, unreviewed).

### 18.5 What the profile gives up

Soundness above category 1 (each system at 1, claimed on attack cost; the proven bounds are
`2^69.58` / `2^70.45` quantum queries against `2^64` and 114.74 classical bits against 128, each
for a tree only under C2 and the open obligations of §18.1);
Falcon above category 1 against a wallet whose proving device leaks `pk`; system B's wallet leaf
at `2^17` (the 48-byte set takes it to `2^18`, task F-2 measures it); about 15 % of capacity at
`W` = 4 MB (§16.2); and the plan's single-category story. A higher level for (S) or (A) is a
release (the record's §6.4); a higher level for (B) is a pool migration, which is why it is set
now.

### 18.6 Privacy assumptions and what is linked (SPEC-176 to SPEC-183)

Since 0.4.4 the privacy goals rest on the assumptions below, stated here so that none is implicit.

**(A) Two hosts that do not collude (SPEC-183).** Private retrieval (§17.6) hides which record a
wallet reads from each host alone (since 0.4.5 this includes which incoming slots it fetched, so
colluding hosts would learn which outputs paid the wallet's requests; SPEC-184, recorded in
`yugen-proofs` `docs/decision-request-tag-retrieval.md` (`1258ac6`)), under the PRG assumption on `H_dpf-prg`. **If the two hosts
of a pair share their DPF keys, they learn every index every wallet read, at once, and from their
logs for every past query too**; logged keys also fall if the 256-bit seeds or the transport of
§17.7 fall later. Nothing in the protocol detects collusion. A wallet chooses its two hosts from
different operators; this is an assumption, not a guarantee.

**(B) Recipient anonymity of packages (SPEC-182).** Required: ANO-CCA of the package scheme of
§10.2 (an adversary given two encapsulation keys and a decryption oracle for both cannot tell to
which key a package was made). What the papers in the reference folder establish:

- [MX23] (V. Maram, K. Xagawa, *Post-Quantum Anonymity of Kyber*, ePrint 2022/1696, PKC 2023):
  Theorem 2 (§5.1, p. 23) bounds the SPR-CCA advantage (strong pseudorandomness of ciphertexts)
  of **round-3 Kyber.KEM** in the QROM by the IND-CPA advantage and the SDS-IND advantage
  (strong disjoint simulatability) of Kyber.PKE, its statistical disjointness and its
  δ-correctness; Corollary 1 (p. 27) concludes ANO-CCA for Kyber.KEM, citing Xagawa (Eurocrypt
  2022, Thm. 2.5 of the ePrint version) for SPR-CCA ⇒ ANO-CCA; Theorem 3 (p. 27) proves
  SSMT-CCA (strong smoothness), and Corollary 2 (p. 29) concludes SPR-CCA, hence ANO-CCA, for the
  hybrid PKE of Kyber.KEM with an **SPR-otCCA** DEM. The IND-CPA and SDS-IND of Kyber.PKE rest on
  MLWE (Lemmas 5 and 6, p. 15, stated informally there).
- [GMP22] (P. Grubbs, V. Maram, K. G. Paterson, *Anonymous, Robust Post-Quantum Public Key
  Encryption*, ePrint 2021/708, Eurocrypt 2022): §5.4 (pp. 19 and 20) finds the anonymity of
  Kyber open because of the nested hashing in its transform and suggests the single-hash
  transform; Theorem 2 (p. 9) gives robustness of a KEM-DEM PKE from a collision-free KEM and an
  FROB / XROB DEM; §5.4 states (as text, not a theorem) that its Theorem 12 (Saber, p. 20) applies
  to Kyber, so Kyber is strongly collision-free in the QROM.

What differs from what Yugen uses, and whether it carries over:

1. **The KEM is FIPS 203 ML-KEM-1024, not round-3 Kyber.** [MX23]'s Kyber.KEM (Fig. 5, p. 14)
   hashes the message first (`m ← H(m)`) and derives the key as `H'(k̄, H(c))`. ML-KEM (from
   memory of FIPS 203, which is not in the folder: to be verified) uses `m` directly, returns the
   `K` of `(K, r) = G(m || H(ek))` without hashing `c` into it, and rejects implicitly with
   `J(z || c)`. Neither paper has a theorem for this transform. [GMP22] §5.4 predicts that the
   single-hash form makes anonymity easier to prove; that is a prediction. **Status: ANO-CCA of
   ML-KEM-1024 is assumed, not proven by a source at hand; carrying [MX23] Theorems 2 and 3 to
   ML-KEM's transform is owed** (task for `yugen-proofs`).
2. **Derandomised coins.** The coins are `PRF_kem(rsk, …)` (§10.2), not uniform; under the PRF
   assumption on `PRF_kem` keyed by the sender's secret `rsk` a hybrid replaces them by uniform
   coins (argument owed, standard).
3. **The DEM** is ChaCha20-Poly1305 under `H_pkg-key(K)` with a zero nonce, one key per package.
   [MX23] Corollary 2 needs it SPR-otCCA (one-time ciphertexts indistinguishable from random,
   with a decryption oracle); that ChaCha20-Poly1305 output is pseudorandom is an assumption on
   ChaCha20 and Poly1305, not from these papers.
4. **Fields outside the PKE.** `pkg_bucket` depends on `ek_d` by design (`b` bits, §17.4); the
   length of a package says whether it has a memo (1,672 or 2,184 bytes, see (E)); `ad` holds only
   public values. Nothing else in the package field depends on the recipient.
5. **Robustness is not relied on.** ChaCha20-Poly1305 is not claimed FROB, so [GMP22] Theorem 2
   does not apply; Yugen does not need robustness, because a recipient rechecks `cm_j` after
   opening (§10.3) and a package that opens under a wrong key credits nothing.

**(C) Address unlinkability through `sig_d` (SPEC-181).** Assumption: `H_sig(scheme || pk || ·)`
is a PRF keyed by the 256-bit secret `salt_d` (or `H_sig` is a random oracle), so `sig_d` of two
addresses of one key are unrelated to anyone without `salt_d`. With the zero knowledge of both
proof systems this makes spends of one Falcon key unlinkable across addresses; an exit reveal
(§13.1.2) publishes `sig_d` of one address only. The lemma that states this is owed to
`statement-theorem.md`.

**(D) What is linked, stated.** Payments to one request: only by a holder of the request since
0.4.4 (SPEC-176). Two transfers with one `nf_1`: by everyone, by design (same payment; their
request amounts XOR, §9.2). An exit: every note and spend of that address (§13.1.2). Deposit and
withdrawal amounts: public. A reused outgoing counter: two outputs of one account (§7.5,
SPEC-180). A host links a wallet's sessions by network address unless the wallet uses an
anonymising transport (§17.8 item 5); with one, sessions are unlinkable under SPEC-178.
Since 0.4.5 (SPEC-184, the slim slice; `yugen-proofs` `docs/decision-request-tag-retrieval.md` (`1258ac6`)): `n_j` is a public function of public
`nf_1` and `j` and adds no linkage; two payments to one request share a tag only on an `n_j`
collision (about `2^-64` a pair; at full blocks about `5 × 10^-6` colliding pairs a day chain-wide,
and only a collision within one request's payments links anything); re-made transfers share
`n_j` as they share `nf_1`. **Residual (referee m-1):** the host sees a fixed transcript, but a
payment carried past `SYNC_SLOT_QUERIES` matches in one sync is fetched, and so becomes spendable,
syncs later (§17.8 item 3); a counterparty who paid several times in one sync can observe the
delayed spend. A holder of `k` can delay that request's payments by flooding (§17.8, SPEC-186); the
flooded request takes one slot in each round of the turn, so at most `ceil(4 / (R + 1))` a sync
with `R` other requests pending; the others get the rest (at most 3, fewer when `R ≤ 2`), and each
one's oldest match waits at most `ceil(R / 3)` syncs (§17.8 item 3; SPEC-194, models S-3; SPEC-197,
models S-6). Recovery of dropped
matches is by a full restore only (SPEC-193), so a flood leaves no partial-restore transcript; its
price is bandwidth for the flooded wallet. A host that corrupts an answer learns nothing from the
wallet's reaction (SPEC-192): since 0.4.7 every answer, address answers included, is checked
against a root both hosts publish (§17.5, SPEC-196), so a corrupted real and a corrupted cover
answer give the same report and host switch. **Residual (SPEC-196, models S-5).** A host that
corrupts a real address answer still delays that payment by one sync (the need is retried with the
other host), and a payee colluding with it can see the delay; a corrupted cover answer delays
nothing. So a host learns at most one bit about one session per corruption, and each corruption
costs it a fault report and the wallet's switch to another host, where at 0.4.6 it could test
every session silently and block the payment for ever. The bit is blurred by the post's uniform
send height within 16 blocks (§17.8 item 6), not removed. **What would reverse the choice:** a finding that `n_j` links what
SPEC-176 did not; a W-4 measurement that makes the window's slot queries unaffordable; or a
server-side filter (OMR, [LT21]; or a refereed post-quantum FMD) meeting the conditions of the
decision record, which can be added later as an optional transfer field and host service with no
circuit change (design study §4.1, §6.2).

**(F) An anonymising transport for posts (SPEC-189; `yugen-models` `docs/findings.md` ("Re-check at yugen-spec 0.4.4: sync privacy", `ac8e5c4`; model `models/syncview.py`), finding P-2).** Assumption:
every mailbox post, address-record write and transfer broadcast reaches its host over a transport
that does not let that host, alone or together with the wallet's sync hosts, learn a network
identity linking the post to the wallet's sync sessions or to its other posts (§17.8 item 6). The
protocol does not provide that transport and cannot detect its absence. **Without it the property
is lost:** a host links a wallet's sends to its syncs and learns when it sent. **Deployment
cost:** every wallet needs access to such a transport for every send; each post is an extra
session at a random height within 16 blocks, so a send reaches the chain up to 16 blocks later
than it could; the anonymity given is that of the transport's own user set, which is outside this
specification. For sync sessions the transport stays a SHOULD (§17.8 item 5).

**(E) Package flags (SPEC-179).** The flags `PKG1`, `PKG2`, `PKG1_MEMO`, `PKG2_MEMO` (§7.1)
publish how many outputs carry an on-chain package and whether each has a memo, so whether an
output went to a static on-chain address (package) or to a request, a mailbox address or change
(no package): a recipient-type and wallet-type fingerprint. Stated, not removed: making the flags
uniform costs two long packages (4,368 bytes) on every transfer, about nineteen times a 232-byte
transfer. **Wallet option ("uniform"):** a wallet MAY write two packages with memos on every
transfer, the extra one to an internal address of its own; its transfers then share one flag
pattern with every other uniform wallet.

## 19. Signature scheme `0x02`: Falcon-1024 (SPEC-139)

Falcon-1024 is specified here in full so that enabling it is a release, not a redesign. **It is
not enabled at launch**: every field that names it is refused by every decoder until the release
that enables it (`SCHEME_FALCON1024_ENABLED` false in the reference). The scheme is round-3
Falcon-1024 with the padded encoding as `yugen-falcon` implements it (`Falcon1024`, `fn-dsa`
0.3.0); constants and checks from `yugen-falcon` `docs/circuit-notes.md`, section "Falcon-1024"
(Published rule; Original counts there). Sizes and the padded-encoding reading are **to be
verified against FIPS 206** (and the round-3 specification), neither of which is in the reference
folder.

1. **Key, key path, key hash.** One Falcon-1024 key pair per account,
   `yugen_falcon::keygen_from_seed_for::<Falcon1024>(falcon_seed_s)` with `falcon_seed_s =
   PRF_falcon-seed-s(sk_m, network || LE32(account) || 0x02 || LE32(group))`, group 0 (§4.2), the pinned key generation
   seeded with `SHAKE256("YugenFn1024KeyV1" || falcon_seed_s)[0..32]`. `pk` is 1,793 bytes
   (`0x0A`, then 1,024 coefficients of 14 bits, most significant bit first), the signing key 2,305
   bytes (`0x5A`, `f`, `g` at 5 bits, `F` at 8). Key hash: `sig_d = H_sig-1024(0x02 || pk ||
   salt_d)`, identifier `0x1f`, body 1,826 bytes (14 Keccak-f); `auth_d = H_auth(rkh_d || sig_d)`
   as for `0x01`. The wallet rules of §4.4 apply unchanged (one signer, self-test with
   `self_test_for::<Falcon1024>()`, storage). A wallet MAY give each address group its own
   Falcon key (a wallet-level option, no circuit cost; each address commits to its own `pk`, and
   a transfer's two spends must share one): group `g ≥ 1` takes `falcon_seed_s` with `LE32(g)`,
   so every group key is derived from the seed and found again on restore (SPEC-150;
   `keys.json` kind `falcon-seed-scheme`, groups 0, 1 and `0x01020304`).
2. **Signature encoding.** 1,280 bytes: `0x3A`, the 40-byte nonce, the compressed `s2` zero-padded
   to 1,239 bytes. It is witness only, never on chain; the digest `m` is §7.4's, unchanged.
3. **Statement (circuit obligations).** A scheme-`0x02` circuit for each mode is the circuit of §11
   with these changes and no other: the witness `h[0..1024]`, and in mode 0 `s2[0..1024]` and the
   nonce; C4's `sig_i = H_sig-1024(0x02 || enc(h) || salt_i)` with the 1,793-byte `enc(h)`; C8 for
   1,024 coefficients; C9's F1 to F5 at `n = 1024` (ring `Z_q[x]/(x^1024 + 1)`), F2 reading
   `z = SHAKE256(r || m)[0..2584]` (19 Keccak-f) and `K = HTP_SAMPLES_1024` = 1,292 draws of
   which at least 1,024 MUST be accepted (failure probability `2^-222.8` a signature), F4 with
   `|k[t]| < 2^21`, F5 against `FALCON1024_BOUND` = 70,265,242 over 2,048 squares (accumulate in
   37 bits). The norm no longer implies the coefficient ranges at 1,024 (`⌊√70,265,242⌋ = 8,382 >
   6,144`), so F3 and the `s1` range remain required. The table-coverage rule (SPEC-69) applies.
   Each proof team MUST, before the enabling release: count the scheme-`0x02` leaf in its system
   (the decision record estimates system A's wallet stack `2^22` → `2^23` and system B already at
   `2^18`) and prove and verify `yugen-falcon`'s known answers at 1,024
   (`tests/vectors/kat-v1-1024-transfer.txt`, `kat-v1-1024-full.txt`) in a test build (task A-1).
4. **Scheme on the wire and in the statement; one consensus mode per scheme (SPEC-150).** A
   transfer whose spends are under scheme `0x02` sets flag `SCHEME2` (bit 9, §7.1); the flag is
   hashed, so `m` binds it. Consensus keeps **one mode per enabled scheme**, `auth_mode[1]` and
   `auth_mode[2]`, each 0 or 1 and each switched at its own height by a release. The statement's
   public inputs keep their layout: the mode byte of `pi` (offset 296, §15.3) and of every bundle
   node digest is `auth_mode[scheme] + 2 × (scheme − 1)` (0 or 1 for scheme `0x01`, as at launch;
   2 or 3 for scheme `0x02`). PC-1 (§11.1.1) checks that byte against the consensus mode of the
   transfer's scheme, and the verifier picks the circuit by it, so after `D2` (item 6) scheme
   `0x01`'s mode-1 circuit and scheme `0x02`'s mode-0 circuit are live together. Replay between
   schemes is impossible three times over: the flag is in `m`; P8 differs (a scheme-`0x01` proof
   carries 0 or 1, a scheme-`0x02` proof 2 or 3, and PC-1 accepts each byte for one scheme only:
   `prechecks.json`, the eight entries of SPEC-150); and A-3's identifiers differ. Verification
   keys are chosen by `(system, kind, mode byte, leaf row)`, the mode byte carrying the scheme
   (A-4). System A's leaf tag for the scheme-`0x02` programs is `"YugenProofA-wallet-mode2-v1"` or
   `"...-mode3-v1"`, 27 bytes, so `E_A`'s input stays 372 bytes and the reserved body length 368
   covers it (A.1); a scheme whose tag had another length would need its own reserved length in
   §3.2.
5. **Bundles.** A bundle is single-scheme (rule B1, §15.1): every node digest carries the mode
   byte, a sub-bundle circuit enforces it on every leaf and a merge circuit on every child, so a
   mixed tree has no satisfying assignment.
6. **Addresses, requests and scheme negotiation; migration.** A scheme-`0x02` full address sets
   flag `SCHEME2` (bit 1, §12.1), which is in its short address and text form; a request sets
   version bit 0 (§9.1). A sender reads the scheme from the address or request and pays it only if
   that scheme is accepted for new notes at the height. The enabling release names two heights:
   `H2`, from which scheme `0x02` is accepted (`auth_mode[2] = 0`) and wallets make new addresses
   under it, and `D2`, the migration deadline. Between them both schemes' circuits are live (two
   anonymity sets: the leaf proof names its circuit) and a wallet migrates by transfers that spend
   its `0x01` notes (both spends of one scheme) and pay its `0x02` addresses. At `D2` consensus
   sets `auth_mode[1] = 1` and leaves `auth_mode[2] = 0`: senders MUST refuse scheme-`0x01`
   addresses and requests, the scheme-`0x01` mode-0 circuit is no longer accepted (PC-1 refuses
   its mode byte 0), and unmigrated `0x01` notes leave by scheme `0x01`'s mode 1 (mode byte 1,
   whose circuit stays live: it needs no signature) or by the hash-only exit, while scheme
   `0x02` keeps running in mode 0. Canary claims follow the same per-scheme modes (§13.2.1). Mode 1 (§11.5) can switch at one height because every
   address already has `rk_d`; a scheme cannot, because a note at a `0x01` address opens only
   under its Falcon-512 key: hence the two heights.

Provenance: the six items are the referee report's §3.3 list (registry, key path, scheme on the
wire, bundles, migration, circuits) and the lead agent's (address format, statement layout, key
hash, signature encoding, circuit obligations, scheme negotiation), Original (the Ycash
developers, 2026), unreviewed; the Falcon-1024 rule is Published (round-3 Falcon as `fn-dsa` and
PQClean implement it, via `yugen-falcon`).

## Appendix A. Proof-system bindings (SPEC-110, SPEC-120 to SPEC-125)

This appendix is normative. Both proof systems prove statements about the same 345-byte leaf
public-input string `pi` of §15.3 (281 bytes before 0.4) (P1 to P9 of §11.1), but neither hashes `pi` with
`H_leaf-pi` for its own transcript: each binds it in its own way, and each binds a verifying
key of its own. What follows records each binding exactly, as built in
`yugen-proof-a` at `60d2fc8` (`src/wallet.rs`, `src/bundle2.rs`, `vendor/leanMultisig/crates/verifier/src/{hash,params,bytecode,transcript,layout}.rs`)
and `yugen-proof-b2` at `68b99d5` (`src/prove.rs`, `src/witness.rs`, `docs/transcript-binding.md`,
`docs/statement-layout.md`), brought up to date in 0.3.3 (SPEC-120) with `yugen-proof-a` at
`c9a01e7` (the mode-1 leaf program `src/wallet/mode1.rs`, `fa32cf1`; the mode-1 tree, `2239a6c`;
rows 7 to 9 by shape, `37fd50c`; `docs/recursion.md` §9.8, §9.11, `docs/parameters.md` §2.2) and
`yugen-proof-b2` at `af0f56d` (the mode-1 circuit `src/statement1.rs`, merged at `ead2dcc`;
`src/params.rs`; `docs/mode1.md`, `docs/parameters.md`). Where a system's document and its code
differ, the code is recorded here.

Each item below is **normative now** unless it is marked **binding from the release that builds
it**: such an item is decided and fixes what each system will build, but no consensus rule rests
on it until the release that ships the built form names it, and until then the item as built
stands. Items marked *informative* bind nothing.

### A.0 Rules for both systems

- **A-1 (one string).** A system's binding `E_s(pi)` of a leaf's public inputs is a fixed,
  injective function of the 345 bytes of `pi` and constants of the system. A leaf proof of
  system `s` is a proof for `E_s(pi)`. Every verifier, the node and every bundle circuit,
  computes `pi` itself (§11.1.2, §15.6 B3) and then `E_s(pi)`; none takes `E_s(pi)`, or any
  part of `pi`, from a prover.
- **A-2 (the same bytes in a bundle).** A sub-bundle circuit holds each leaf's 345 bytes once,
  enforces PC-1 and PC-2 on them (BC-1), and computes from those same bytes both `lpi_i =
  H_leaf-pi(pi_i)` and `E_s(pi_i)`; it verifies the leaf proof for `E_s(pi_i)` and for no
  other value.
- **A-3 (identifier first).** Before any challenge, the transcript of every proof absorbs an
  identifier that is a collision-resistant digest of the program or constraint system **and
  of every field of the parameter row** under which the proof is made (folds, reductions,
  query counts, grinds, rate, salt, challenge field, zero-knowledge layout), and then the
  public input. Two circuits, or one circuit under two rows, have distinct identifiers. A
  circuit that verifies a proof in-circuit starts the in-circuit transcript with the same
  identifier, as a constant of the circuit.
- **A-4 (consensus constants).** There is one identifier per `(system, kind, mode, leaf row)`:
  kind is leaf, sub-bundle or merge; mode is the mode byte `auth_mode[scheme] + 2(scheme − 1)` of
  §19 item 4 (0 or 1 at launch; 2 or 3 for scheme `0x02`), so the scheme is part of it; leaf row is the parameter row of the
  leaf proofs the tree carries (SPEC-120). A leaf identifier depends on the mode and the leaf
  row; a sub-bundle identifier on the leaf row (the constants of its in-circuit leaf verifier),
  the mode (the leaf program's size and tag, or the leaf's identifier, are constants of it) and
  the node row; a merge identifier on the node row and, through the leaf claim it carries or the
  leaf identifier it holds, on the mode and the leaf row. A merge proof is therefore for one
  mode and one leaf row even where a system's merge program is the same for two of them (system
  A's merge statement `stmt_M` carries `seed_S` and `seed_L`, A.1). These identifiers are
  consensus constants of the release that sets the parameter rows (plan step 1b.1) and are
  recomputed by the verifier crates (step 1.1) from the shipped programs and rows. A verifier
  never takes one from a proof, and takes the mode from consensus (PC-1): it refuses a leaf
  program, or a tree's set of identifiers, of the other mode before it reads the proof. The rows
  are those certified for `MAX_TREE_PROOFS` (§15.2) under A-7.
- **A-5 (hashes registered).** Every hash a system computes in these bindings is in a class of
  §3.3. A system's separation of its own hash calls from each other is part of that system's
  soundness composition and of the step 0.6 review, not of this specification.
- **A-6 (changes).** A change to `E_s`, to an identifier's layout or to a registered hash call
  is a change of this appendix and of the system's verifying keys. It changes neither `pi`,
  `H_leaf-pi`, the node digests nor `bstmt`.
- **A-7 (rows certified at the true rate; SPEC-124, SPEC-125).** A consensus row's query count
  at every query round is at least what that round needs at its **true rate**: the rate of the
  code the round actually queries (for system A's plain WHIR levels `(2^mu_i + kappa_i) /
  2^(mu_i + r_i)`, where the affine combiner adds `kappa_i` coefficients to a level of `2^mu_i`;
  for its hiding opening, the layout's `lf_i / N_i`), never the nominal `2^-r_i`, for a tree of
  `MAX_TREE_PROOFS` proofs with every round of every proof counted and no grinding. Where the
  count depends on the stack size, the row holds a count per shape and the verifier takes the
  shape's count; a shape with no count is refused. The rows that meet this as built are listed
  in A.1 and A.2; the certifying computation is `yugen-proofs/soundness` (revisions 5 and 6),
  not this specification.
- **A-8 (zero knowledge of leaf proofs only; SPEC-123).** A wallet MUST produce every leaf
  proof in the zero-knowledge form of its system (system A: row 8, the masked leaf row of a
  tree; system B: the zero-knowledge leaf, `ZkLeaf`). Sub-bundle and merge
  proofs need not be zero knowledge: every node witness is a function of leaf proofs, child node
  proofs, public inputs and public parameters, all of which are published (`yugen-proofs/docs/
  zk-quantum.md` §4, hypothesis N), and a node program that gains an input that is none of
  these needs this item revisited. **Binding from the release that builds it**: consensus
  accepts leaf proofs only under a zero-knowledge leaf identifier, so a transparent leaf proof
  is invalid in a tree. As built, system A's consensus leaf rows are 7 (transparent) and 8, and
  its sub-bundle program for row 8 does not build yet (A.1).
- **A-9 (transcript; SPEC-121, SPEC-141). Binding from the release that builds it.** Every proof
  of both systems, leaf and node, uses the spBCS transcript of A.3 with its domain tags and an
  **80-byte** per-proof salt (`PROOF_SALT_BYTES`, a row field; 64 bytes until 0.4). Until then
  each system's transcript as built, A.1 and A.2, stands.
- **A-10 (leaf salts; SPEC-122, SPEC-141). Binding from the release that builds it.** Every
  Merkle leaf of every commitment of a leaf proof carries a salt drawn for that leaf, of **80
  bytes in system A** (whole 8-byte words) and **96 bytes in system B** (whole 32-byte field
  elements) (`LEAF_SALT_BYTES_A`, `LEAF_SALT_BYTES_B`, row fields; 64 bytes until 0.4); node
  proofs carry no leaf salt (0 bytes). §18.4 derives the lengths from the `2^-128` target over
  `Q = 2^37` lifetime proofs. As built: system A's rows 6 and 8 carry 32-byte salts
  (the 64-byte form is in progress, not committed); system B's rows carry 256-bit salts by
  default and 512 bits as a row option (`Row::with_salt_bits`), not the default.
- **A-11 (where every salt comes from; SPEC-153).** The proof salt, every leaf salt and every
  mask or blinder of a leaf proof are drawn **fresh for every proof** from one of two sources,
  and from nothing else: (a) a **64-byte seed from the operating system's generator** (at least
  256 bits of state behind it), expanded with SHAKE256 by domain tag and counters, as system A
  built it: block `(tag, a, b)` is `SHAKE256(seed(64) || tag(8) || LE64(a) || LE64(b))[0..128)`,
  the proof salt the first `PROOF_SALT_BYTES` bytes of the block of its tag at `(0, 0)`, each
  leaf salt read from the block of its tree's tag at its position; or (b) **caller-supplied
  entropy**, a source that returns independent uniform blocks for distinct addresses (for a device
  that can afford full entropy for every block; then no assumption on SHAKE256 is used for
  hiding). A seed or salt MUST NOT be derived from the wallet's keys, the statement, the witness
  or any public data, MUST NOT be reused across proofs, and is never stored after the proof is
  made. Under (a) zero knowledge holds under the assumption that SHAKE256 keyed with a 512-bit
  uniform seed is a pseudorandom function of the tagged counters (system A's finding S-1, its
  `docs/parameters.md` §2.3); under (b) the statistical statement of `zk-quantum.md` applies as
  stated. System B builds the same two sources; until it does, its salts come from its
  library's generator as built, and the release that builds A-10 names system B's generator and
  its input length in §3.3. Provenance: the two sources and the expansion are system A's as
  built (`yugen-proof-a` `vendor/leanMultisig/crates/keccak256/src/prg.rs`, its lead decision Q3),
  Original (the Ycash developers, 2026); the use of an extendable-output function as a
  pseudorandom generator is standard (FIPS 202 §6.2 and SP 800-185, from memory, not in the
  folder). **Binding from the release that builds A-9 and A-10.**

### A.1 System A (leanVM, `yugen-proof-a`)

**Public input.** A leanVM proof carries 256 public bits: 32 bytes, held as two 128-bit cells
(bytes 0 to 15 and 16 to 31, each little-endian). Keccak-256 below is the original Keccak
padding (`0x01 … 0x80`, rate 136, capacity 512, output the first 32 bytes, lanes
little-endian).

**Leaf binding as built for 0.3 (`wallet::public_bytes`, `wallet::public_input`).** The 0.3
layout over the 281-byte `pi`, recorded as built; **0.4's layout follows it and is binding from
the release that builds it** (SPEC-144).

```
E_A(pi) = SHAKE256( anchor_root(32) || nf_1(32) || nf_2(32) || cm_1(32) || LE64(fee)
                 || cm_2(32) || reg_root(32) || m(64) || LE64(vb_in) || LE64(vb_out)
                 || auth_mode(1) || tag(27) )[0..32]                                   308 bytes
tag = "YugenProofA-wallet-mode0-v0"      (mode 0; ASCII, 27 bytes)
```

Offsets: `anchor_root` 0, `nf_1` 32, `nf_2` 64, `cm_1` 96, `fee` 128, `cm_2` 136, `reg_root`
168, `m` 200, `vb_in` 264, `vb_out` 272, `auth_mode` 280, `tag` 281. It is `pi` with `cm_2`,
`reg_root` and `m` moved so that every 32-byte value starts on a 16-byte cell and every 64-bit
value fills a lane, followed by the tag: a permutation of `pi` and a constant, so A-1 holds.
The call is unframed SHAKE256 and is registered in §3.3; §3.2 reserves the body length 304
for it. **0.4 layout (SPEC-144; binding from the release that builds it).** Over the 345-byte
`pi`, the same principle (every 48-, 32- and 64-byte value on a 16-byte cell, every 64-bit value on
a lane, then the tag), one 32-byte output:

```
E_A(pi) = SHAKE256( anchor_root(48) || nf_1(32) || nf_2(32) || cm_1(48) || cm_2(48) || reg_root(48)
                 || m(64) || LE64(fee) || LE64(vb_in) || LE64(vb_out) || auth_mode(1) || tag(27) )[0..32]     372 bytes
tag = "YugenProofA-wallet-mode0-v1" or "YugenProofA-wallet-mode1-v1"    (27 bytes)
```

Offsets: `anchor_root` 0, `nf_1` 48, `nf_2` 80, `cm_1` 112, `cm_2` 160, `reg_root` 208, `m` 256,
`fee` 320, `vb_in` 328, `vb_out` 336, `auth_mode` 344, `tag` 345. A permutation of `pi` and a
constant, so A-1 holds; §3.2 reserves the body length 368 for it, and §3.3 records its length
(372) against every other unframed input. **How the 48-byte digests reach system A's proofs:** a
leanVM proof carries 256 public bits, so P1, P3 and P9 (48 bytes each) are bound into it only
through this 32-byte hash; a collision of `E_A` fools system A only, never system B, which
absorbs the 48-byte values whole (A.2). Only one side of such a collision must be fresh: the
published `pi` begins with the anchor root and its `m` covers the anchor block hash (SPEC-135),
but the proven side can be any statement the prover can prove over a tree of its own, computed
offline; with `2^k` proven-side values stored the online work is `2^(256−k)`, the `2^128` class
at the balance point, and for a system A canary claim both sides are constants, so an `E_A`
collision fires that claim wholly offline at `2^128` (a pause, §13.2.1; SPEC-147). The 48 bytes of the binding set are
therefore enforced at category 4 by the statement's hash calls inside both circuits (C4, C5, C6,
C11 recompute every 48-byte digest from the witness), and the public inputs' transport into
system A is at 32 bytes; §18.3 records it as A's own part. The mode-1 leaf program is built (`src/wallet/mode1.rs`, `fa32cf1`; SPEC-120): it is its
own program, 23,750 instructions (`2^15`) against the mode-0 program's 187,746 (`2^18`), and
uses the same layout with `auth_mode` = 1 at offset 280 and the 27-byte tag
`"YugenProofA-wallet-mode1-v0"`, so the reserved length covers it (as built for 0.3; under the
0.4 layout the mode byte is at offset 344 and the tags are `-v1`, above). Each mode's tag and mode
byte are constants of its program; a leaf proof of one mode is no proof for the other's
`E_A` or under the other's verifying key.

**Verifying keys (`Bytecode::new`, `ParamSet::bind_iv`).** A program's IV is

```
IV(program)   = Keccak-256( TAG || LE64(w_0) || … || LE64(w_{n−1}) )      w = the stacked bytecode words
TAG           = "leanvm-m2" (9 bytes) for the 256-bit-field build with the MUL2 table, which every
                consensus row (5 and above) uses; "leanvm-v1" for the 128-bit build
seed(program, row) = Keccak-256( "leanvm-params-v1" || IV(program) || descriptor(row) )
descriptor(row)    = LE64 of each field of the row in order: id, round target (2^64 − 1 for none),
                     the four grinds, the two folding factors, the two domain reductions, the
                     residual bound, the salt words, the query table (0, then per rate and stack
                     size its length and counts; or 1, its length and the list by level rate),
                     and the challenge field's bits when not 128
```

Row 0 takes `IV(program)` itself, which does not bind the row: **row 0 is never a consensus
row** (A-3). Every other row's `seed` binds the program and every field of the row.

**Consensus rows and the keys of a tree (SPEC-120, SPEC-124).** The rows a verifier accepts are
7 and 8 for leaf proofs (`yugen-cat1-tree-leaf`, transparent; `yugen-cat1-tree-leaf-salted`,
every mask and the hiding opening) and 9 for sub-bundle and merge proofs
(`yugen-cat1-tree-node`); rows 0 to 6 are refused in both roles (`bundle2::CONSENSUS_LEAF_ROWS`,
`CONSENSUS_NODE_ROWS`). Their query counts are held **by shape** under A-7 (`Queries::ByShape`,
a list per rate `2^-1` to `2^-4` and stack `2^16` to `2^30`; `yugen-proof-a/docs/parameters.md`
§2.2). **Since 0.4.2 the counts are those of the "every t" convention** (SPEC-168: the lead
architect's ruling of 2026-11-19 in `yugen-proofs` `docs/decision-qrom-counting.md` revision 1,
head `a214558`, §0, §3 and its appendix; the classical tree condition read as [SG26] Theorem 6.6
(2) states it, for every query bound `t`, so a round needs `kappa_C + 1 + log2 N + log2(1 + k_q)`
bits, 157.0 to 158.8 at category 1 per row, where 0.4.1's counts used the book need of 152.52 and
the build's 153.0-bit rule): the wallet statement's leaf at row 7 has **233, 165, 165, 165**
queries at rate 1/4 (**380, 173, 173, 173** at rate 1/2), at row 8 **233, 166, 168, 185** at rate
1/4 (**386, 174, 180, 228** at rate 1/2), the soundness calculator's revision 9 figures (the
record's appendix; calculator figures, not yet a build's re-run). Row 9 grows by 6 to 15 queries a
level at every shape and rate (the record's §2.2 table); its counts are **to be restated from the
build's re-run at the revision-9 counts** and are not given here. 0.4.1 stated 226, 161, 161, 161
(369, 168, 168, 169) for row 7, 227, 161, 164, 180 (375, 169, 175, 220) for row 8, and for row 9
at rate 1/2 369, 168, … with 169 and 174, 169 and 171, or 170 at its last levels (163, 162, 161 at
rate 1/4): every one of these is below its row under every `t`, so no proof built at them meets
category 1 as now counted (the record, §2.2). (Category 1 here is the row's per-round need; how
the category is claimed for the tree, on attack cost with the proven bounds and their conditions
beside it, is §18.1, SPEC-175.) Row 8 has
no schedule at some shapes (at rate 1/4 the stacks `2^17`, `2^20`, `2^23`, `2^26`, `2^29`); a
stack the row does not admit is raised to the least admitted size (the mode-1 masked leaf:
`2^20` to `2^21`). The query table is part of `descriptor(row)`, so every seed binds it.

A tree's three keys are `seed_L = seed(leaf program of the consensus mode, leaf row)`, `seed_S`
and `seed_M` (below). `seed_S` depends on the leaf row (its in-circuit verifier's constants), on
the mode (the leaf program's size and tag) and on the node row; `seed_M` on the node row and on
the leaf program's size. Each of the three differs between the modes (`tests/bundle2_mode1.rs`,
`the_mode_1_tree_has_its_own_verifying_keys`). The sub-bundle program for leaf row 8 does not
build yet (its guest has no salted-leaf verifier, task N-5 of `docs/recursion.md`); trees of row-8
leaves are therefore not yet provable.

**Transcript start (`Sponge::new`).** A proof's transcript begins with one Keccak-f on a zero
state whose lanes 0 to 3 are the verifying key's `seed` and lanes 4 to 7 the 32-byte public
input; every challenge is drawn after it, so A-3 holds for the leaf (`seed` of the leaf
program under the leaf row) and for each bundle program (its own `seed` under the node row).
This permutation input has byte 135 equal to zero, where the last block of every padded call
of §3.3 (SHAKE256, SHA3-256 or Keccak-256) has bit 7 of byte 135 set, so it is the input of no
hash call.

**Bundle programs (`bundle2::statement_sub`, `statement_merge`).** Since `60d2fc8` system A
proves the bundle statement with two programs, sub-bundle and merge. The 32 bytes a bundle
proof is for are

```
sub-bundle:  Keccak-256( seed_L(32) || D(32) || claim_L )
merge:       Keccak-256( seed_M(32) || seed_S(32) || seed_L(32) || D(32) || claim_M || claim_S || claim_L )

seed_L = seed(leaf program of the consensus mode, leaf row)
seed_S = seed(sub-bundle program, node row)          seed_M = seed(merge program, node row)
D      = the node digest of §15.3 (bstmt at the root)
claim  = the deferred claim on a program's stacked bytecode: each coordinate of its point, then
         its value, each a scalar a + b·z written as cell a then cell b (16 bytes each, LE)
```

The seeds are consensus constants (A-4); the points travel with the proof and the verifier
recomputes each claim's value by evaluating the shipped bytecode at the point. A point's
length is fixed by its program's bytecode size, so each preimage has one length per kind, and
the first 32 bytes, a seed, differ between the kinds. These are unframed Keccak-256 calls,
registered in §3.3: the padding domain separates them from every framed and tree-node call,
so no frame is required (SPEC-110). `yugen-proof-a/docs/recursion.md` §9.1 still describes the
single-program form of this wrapper, `Keccak-256(seed || leaf_seed || D || own claim || leaf
claim)`; the two-program form above is what the code proves.

**In the bundle programs.** The sub-bundle program takes the **344** bytes of each `pi` other
than the mode as advice, puts its own mode cell at offset **296** (PC-1), enforces PC-2 (bytes 48
to 80 against 80 to 112), and from the same bytes computes `lpi` (framed SHAKE256 over the 349
bytes, with leanVM's Keccak-256 builtin and the padding byte completed to SHAKE256's) and
`E_A(pi)` in the 0.4 layout (372 bytes), for which it verifies the leaf proof under `seed_L`
(A-2); every 48-byte value of the advice enters both hashes whole (§11.3, SPEC-146). (As built
for 0.3: the 280 bytes of the 281-byte `pi` other than the mode, the mode cell at offset 248.
Binding from the release that builds 0.4's layout.) `bundle2::verify` takes the consensus mode and refuses a leaf program of the
other mode (`P8`) before it computes anything (A-4).

### A.2 System B (Binius64, `yugen-proof-b2`)

**Leaf binding (`Public::words`).** The leaf's public input is **44** words of 64 bits (0.4
layout; 36 as built for 0.3), observed by the transcript as they are (`observe_words`), without
hashing:

```
E_B(pi) = the 44 little-endian words of  pi[0..296] || pi[296] || 7 zero bytes || pi[297..345]     352 bytes
        = anchor_root (6) nf_1 (4) nf_2 (4) cm_1 (6) cm_2 (6) fee vb_in vb_out m (8) auth_mode reg_root (6)
```

It is `pi` in its own order with `auth_mode` widened to a word, so A-1 holds. (0.4 layout, binding
from the release that builds it; as built for 0.3: 36 words over the 281-byte `pi`,
`pi[0..248] || pi[248] || 7 zero bytes || pi[249..281]`.)

**Statement identifier (`StatementId::bytes`).** Before any other transcript interaction the
prover and verifier observe `SHA-256(id)`: for zero-knowledge proofs as the message of the
library's `prove_sig` / `verify_sig`, for transparent proofs by the same `observe_message`.

```
id = LE32(28) || "YugenProofB2/statement-id/v1" || BINIUS64_PIN (40 ASCII hex characters)
  || "hash-suite:sha256;field:ghash128;" || LE32(len(name)) || name || cs_digest(32)
  || log_inv_rate(1) || zk(1) || LE16(security_bits)

name      = the circuit's name, for example "wallet/mode0"
cs_digest = SHA-256 of the serialized constraint system (for a stamped system, its key digest)
zk        = 0 transparent, 1 zero-knowledge with the pin's wrapper layout, 2 zero-knowledge with
            committed derivation (`docs/transcript-binding.md` calls this a flag; the code has
            three values)
```

Order of a leaf proof's transcript: `SHA-256(id)`; the **44** words (36 as built for 0.3); the
pad oracle (zero knowledge) and the trace commitment; the first challenge. `bundle.json` kind
`leaf-binding` gives `pi`, `lpi`, `E_A`'s input and output and `E_B`'s 352 bytes for one leaf,
and for that leaf with byte 32 and byte 47 of each of P1, `cm_1`, `cm_2` and P9 altered (S7,
SPEC-146): every altered value changes all three. A bundle circuit that verifies a leaf
proof in-circuit starts its in-circuit transcript with the leaf's `SHA-256(id)` as a constant,
one per mode (`docs/transcript-binding.md` §4, task B-2 of its parameters document).

**The identifier as built at `af0f56d` (SPEC-120).** The layout above is label version 1. The
code has since moved to label version 2, which carries the whole parameter row, so A-3 holds for
every row and not only for the rows the library derives from the pin:

```
id   = LE32(28) || "YugenProofB2/statement-id/v2" || BINIUS64_PIN (40 ASCII hex characters)
    || "hash-suite:sha256;" || LE32(len(name)) || name || cs_digest(32) || zk(1) || row

zk   = 0 transparent, 2 zero-knowledge with committed derivation, 3 zero-knowledge with the pin's
       wrapper layout and the public transpositions computed directly (1, the pin's layout with
       hinted transpositions, is retired)
row  = "row/v2" (SHA-256 Merkle hash; "row/v3" || hash byte for another) || level(1)
    || LE16(round_centibits) || log_inv_rate(1) || LE16(n_queries) || grinding_bits(1)
    || LE16(digest_bits) || field(1) || LE16(field bits) || LE32(len(field name)) || field name
    || LE32(tree_proofs) || LE16(cell_bits) || LE16(salt_bits) || LE16(proximity_m)
```

`name` is `"wallet/mode0"` or `"wallet/mode1"` for the two leaf circuits; the two modes differ in
`name` and in `cs_digest`, each of which alone separates them.

**The consensus row (SPEC-125).** System B's consensus row is the category-1 row
(`Level::Cat1`, cargo feature `cat1`): unique decoding, a 256-bit challenge field
(`GF(2^256) = GHASH[Y] / (Y^2 + X·Y + X)`), 256-bit digests, no grinding, a tree of
`MAX_TREE_PROOFS` proofs, every round at the row's own need under the "every t" convention
(SPEC-168; `yugen-proofs` `docs/decision-qrom-counting.md` revision 1, `a214558`: 158.59 bits at
rate 1/8, `round_centibits` 15,859; the need differs by rate, 158.50 to 159.46), and **192
queries at rate 1/8** (385, 235 and 174 at rates 1/2, 1/4 and 1/16), the leaf's rate being 1/8;
counted by `yugen-proofs/soundness` revision 9 (`cat1_row.py`; weakest algebraic round 226.00 bits
as 0.4.1 stated it, not re-read for 0.4.2). 0.4.1 stated 152.52 bits a round (`round_centibits`
15,252) and 184 queries (368, 225, 168): the book convention (`t ≥ k_q`), which the ruling
retires. The rate-1/4 node built at 226 queries does not meet 235 (the record, §2.2); proofs of
the 184-query build are below the row. FRI
over the Reed–Solomon code queries at its nominal rate, so A-7 adds nothing here. The default
build's row (`Level::Pin96`: 96 bits for the query phase, 116 queries at rate 1/8) is never a
consensus row. Not yet run under the `cat1` build: the mode-1 leaf (`docs/mode1.md` task M-1).
*Informative*: the candidate list-decoding rows (Johnson regime, `m = 10`) are **111 queries at
rate 1/8 and 82 at rate 1/16** under every `t` (the record, §2.2; 0.4.1 stated "107 or 102", and
102 is withdrawn). They rest on a preprint, DKT26 (Cryptology ePrint Archive, Paper 2026/2056, as
the record and `yugen-proofs` `docs/binius-johnson-row.md` cite it; not read for this
specification), are **candidates, not certified**, and are not consensus rows.

SHA-256 is another function than every call of §3.3, so nothing in system B needs a frame.

### A.3 The spBCS transcript (SPEC-121, SPEC-122; binding from the release that builds it)

Both systems will replace their transcripts as built (A.1's duplex sponge, A.2's challenger) by
the **series–parallel BCS (spBCS) transformation** of C. Sharp and P. Grubbs, *Faster and
Smaller Anonymous Credentials from Standardized Signatures*, Cryptology ePrint Archive, Paper
2026/2615 (no venue or year stated on the copy read): Protocol 6.5 (p. 57) in its totally
ordered form (no merges), whose security is their Theorem 6.6 (p. 58), part (2), knowledge
soundness in the QROM with extraction error `eps_ex(t) = 2 sqrt(k_q / 2^(8(b+e))) + 6 (t +
k_q)^2 (eps_k + c' (t + k_q) / 2^(8b))`, and part (3), everlasting zero knowledge (p. 59), whose
salt terms the proof salt sets. Provenance: the transformation and the theorem are **Published**
([SG26] in `REFERENCES.md`; by p. 57 its Section I.1 fixes the encodings of the oracle's inputs,
the Merkle layout and the samplers, which this specification has checked only through
`qrom-compilation.md`); the byte-level instantiation below (part tags, labels, field order, the running hash
state) is **Original (the Ycash developers, 2026)** as an engineering choice within the paper's
Section I.1, and is specified in full in `yugen-proofs/docs/qrom-compilation.md` §2 (revision
2), which this section follows. The QROM bits it yields for a tree of 20,000 proofs are **69.58
for system A and 70.45 for system B** (with SHAKE256 streams) against the target of 64, under the
"every t" counts (SPEC-168; `yugen-proofs` `docs/decision-qrom-counting.md` revision 1, `a214558`,
§2.2: condition Q improves because `e` rises), computed there and in `yugen-proofs/soundness`
revision 9, not here. 0.4.1 stated 67.54 (A) and 67.43 (B) from revision 6. These are proven
figures only under the conditions §18.1 lists (SPEC-175): for a tree of proofs they hold under the
recursion heuristic C2, the open obligations K-A and K-B, [SG26] Theorems 6.6 (2) and I.16 (1) and
Lemma QC, not unconditionally; the classical proven level is 114.74 bits (§18.1), and category 1 is
claimed on attack cost.

Per proof the prover draws a **proof salt** `s` of 80 bytes (64 until 0.4; A-9) from the
source A-11 names. Messages are
numbered in protocol order; a prover message's item is its non-oracle part followed by the
Merkle root of each oracle string it commits; a verifier message's item is the first 32 bytes of
its stream (the write-back). For verifier message `i`:

```
u_i = H_ch( tag_ch || label || s || pre(x) || item_1 || … || item_(i−1) )     32 bytes
y_i = SHAKE256( tag_st || u_i || s )[0 .. 32 + e_i)                          the message's challenges are read from a prefix
item_i = y_i[0 .. 32)
```

`pre(x)` is a 4-byte big-endian length and the statement's bytes: the verifying key or its
digest, the identifier of A-3, the parameter row and shape, and every public input (for a leaf,
`E_A(pi)` or the **44** words of `E_B(pi)`). Items have fixed lengths in the row's fixed schedule.
Prover and verifier keep one running hash state over the key's input and finalise a copy of it
for each key. The proof carries `s`, the items of the prover messages, and one salted leaf with
its authentication path per **distinct** queried position.

| Part (domain tag, first input byte) | System A (leanVM) | System B (Binius64) |
|---|---|---|
| challenge input (key) | `Keccak-256(0x10 || "Yugen/spBCS/A/v1" || s || pre(x) || items)` | `SHA-256(0x20 || "Yugen/spBCS/B/v1" || s || pre(x) || items)` |
| Merkle leaf | `Keccak-256(0x11 || ser(row) || r)` | **category 1 row:** BLAKE3 `derive_key(C_leaf, ser(values) || r)`, `ser(values)` zero-padded to whole 64-byte blocks so that `r` starts a block; **SHA-256 build:** `SHA-256(0x21 || ser(values) || r)` |
| Merkle internal node | `Keccak-256(0x12 || left || right)` | **category 1 row:** BLAKE3 `derive_key(C_node, left || right)`, one compression with `h = K_node`, `t = 0`, `b = 64`, flags `CHUNK_START | CHUNK_END | ROOT | DERIVE_KEY_MATERIAL` (`0x4b`); **SHA-256 build:** the SHA-256 compression function from a fixed, domain-separated initial state on `left || right` (no tag; `0x22` reserved for a tagged form) |
| stream point | `SHAKE256(0x13 || u_i || s)` | `SHAKE256(0x23 || u_i || s)` |

The labels are 16 ASCII bytes. `r` is the leaf salt: 80 bytes (system A) or 96 bytes (system B)
on every tree of a leaf proof, empty on node proofs (A-10).

**System B's Merkle hash (SQ-48; SPEC-152).** The category 1 consensus row uses **BLAKE3 in its
`derive_key` mode** (the BLAKE3 specification's defined mode, not a bare compression), with the
two contexts `C_leaf = "Yugen 2026-11-19 spBCS system B Merkle leaf v1"` and `C_node = "Yugen
2026-11-19 spBCS system B Merkle node v1"` (46 ASCII bytes each), whose context keys are
constants of the verifier and the circuit (`K_node =
02e6ff37444ae8befc9ddc0505d3bd40a1b3d9924b45d148905602e214e51cc8`, `K_leaf =
f8f115b975526ca1c5cf5a1196ff0987c98a2f9ac6debfc3c0afc5aa96faf3dc`, as `yugen-proofs`
`docs/qrom-compilation.md` §2.8 B-4 records them from system B's build; not recomputed by this
specification's checkers, which have no BLAKE3); leaves and nodes are separated by
the context, no tag byte, no level or position; every leaf is at most 1,024 bytes (one chunk).
**The SHA-256 build stays selectable by a row field** (the row's Merkle hash is in the statement
identifier, `row/v2` for SHA-256, `row/v3` or later with a hash byte for another, A.2, so proofs
of the two builds cannot be confused), and is the fallback if the conditions of `yugen-proofs`
`docs/decision-b-merkle-hash.md` revision 3 §10 fail: category 1 only (a category 3 row uses
SHA-384 or SHA3-384, never BLAKE3's extended output); the framing above with its acceptance tests
before any certified figure is quoted; modelling assumption MA-2' (the `derive_key` values as
independent random oracles on IV-constrained inputs, `qrom-compilation.md` §2.8) reviewed by the
referee; the external cryptographer's answers to Q-H1 and Q-H2 before activation. As built at
`af0f56d` the trees were plain `blake3::hash` with no separation (finding H-1.6 there): **not a
consensus form**. §3.3 and §18.3 name the same hash. Provenance: BLAKE3 is Published (the BLAKE3
specification, `blake3-spec.pdf` in the reference folder, as read by `decision-b-merkle-hash.md`
§9, not re-read here); the framing is Adapted (H-1.7 there: `derive_key` with contexts naming a
Merkle part), by the Ycash developers, 2026. System A's part tags are **16 bytes,
the tag value then fifteen zero bytes, as built** (`qrom-compilation.md` §2.8 A-1), and this
specification fixes that width: with an 8-byte tag a stream point under 0.3's 64-byte salt would be
104 bytes, Falcon's hash-to-point length (§3.3). The table's `0x10` … `0x13` name the tag value. The proof salt enters every challenge input and every stream point
and nothing else. Every challenge set has power-of-two size and is read as a fixed-width prefix
of its stream, so no sampler rejects. *Informative*: system B MAY use counter-mode SHA-256
streams (`SHA-256(0x23 || u_i || s || ctr_be32)`, `ctr = 0, 1, …`) in place of SHAKE256 only if
its measured in-circuit cost is lower; that form rests on an adapted theorem (Lemma X of
`qrom-compilation.md`, Original as far as checked) and costs one bit of the tree's QROM margin.

Registration in §3.3, from the same release: system A's key, leaf and node calls are Keccak-256
(already registered); the stream points are unframed SHAKE256 of **128 bytes** (system A: 16-byte
tag, 32-byte key, 80-byte salt) and **113 bytes** (system B: 1-byte tag) beginning `0x13` or
`0x23`. (0.3 listed 97 bytes for both; system A's are 112 bytes as built with 64-byte salts.) Every
framed input begins `0x59` and the Falcon labels begin `0x59 0x75`, so neither is a stream point;
the other unframed SHAKE256 inputs of §3.3 have other lengths (the hash-to-point input 104 bytes,
system A's leaf public-input hash 372, ML-KEM-1024's `J` 1,600 and `PRF_eta` 33), checked pairwise
in §3.3. The tags `0x10` to `0x13` and `0x20` to `0x23` separate the two systems' calls
from each other; each system's four parts are separated by their first byte.

*Informative: the lead agent's decisions of 2026-11-19* (`yugen-proofs/docs/qrom-compilation.md`
§0, D-a to D-c; `zk-quantum.md` §0; `yugen-proof-a/docs/parameters.md` §2.2, decisions D1 to D5),
open to the lead architect's review, and where this specification records each: D-a, the spBCS
transcript for both systems with SHAKE256 streams by default (A-9, this section); D-b, 64-byte
leaf salts on every tree of a leaf proof and a 64-byte proof salt (A-9, A-10), **superseded by
0.4's 80-byte (system A) and 96-byte (system B) leaf salts and 80-byte proof salt** (SPEC-141, A-9,
A-10; D-b's 64 bytes stand only as the decision of record before 0.4); D-c, zero
knowledge of leaf proofs only (A-8); system A's D1 (row 8 the masked leaf row of a tree) and the
true-rate schedules of rows 7 to 9 (A-7, A.1); system B's category-1 row, 184 queries at rate
1/8 when D-a was recorded, **192 since 0.4.2** under the "every t" counts (A.2, SPEC-168). Not recorded here, being each system's own: system A's D2 and D3 (`MUL2` under the
masked row; the simulator gate), the salt generator (finding S-1 of system A's parameters
document), and the open obligations K-A, K-B (knowledge form of the rounds outside the
openings) and Z-A1 to Z-B6 (each leaf IOP's honest-verifier zero knowledge), on which the
published theorems' hypotheses still depend.

## Appendix B. Bundle mining: node templates and relay (informative, SPEC-202 to SPEC-205, SPEC-210, SPEC-212)

Nothing in this appendix is consensus. It summarises how nodes, pools and miners produce what §13.3.3,
§13.3.12, §15.2 and §16.2 require; the design record, the decision record and their referee reports are not published.

**Node templates (phase 1; per-proof tasks since 0.5.1, SPEC-212).** A bundling node assembles the
tree itself (class-first, in canonical order) and hands out **one proof at a time** as a task built
for a payout, in the model of `getcoinbasetemplatefor`. A published node is up to four tasks:

| Task | Proof | Needs | Ready when |
|---|---|---|---|
| `b-internal` (left, and right for 3 or 4 inputs) | System B Internal | its inputs (two leaves' wallet proofs or two children's B proofs; one for an odd end); **only its own payout script** | its inputs are verified |
| `a` | System A's proof of the node | its inputs in System A; **the node's whole record list** | the node's Internal proofs are verified and the `a` and `b-top` provers are designated |
| `b-top` | System B Top | the node's Internal proofs; **the node's whole record list** | as `a` |

| Call | Does |
|---|---|
| `getbundletemplate "payout"` | returns one task: the system and proof kind, the node's kind and input count, the inputs' digests or leaf public inputs, the caller's record cell (its payout script as one of the three templates), and for `a` and `b-top` the four record cells, `attr`, the six cells and the mode; the proof the miner returns is for that statement only. No chain tip is in a task (TP-3): a task is valid for as long as its leaves are |
| `submitbundlework` | takes **one proof** of one task (the lead architect's O-6: a low-memory miner holds one proof at a time); the node verifies it, records the prover's cell, and lists the tasks it unblocks |
| `getbundleinputs` | the inputs a task's prover needs (the children's proofs of its system, the Internal proofs, or the leaves' wallet proofs) |

The two Internal tasks of a node are independent and go to different miners; a reissued Internal
task (a lease that ran out) costs nothing else, because no other proof depends on who proved it
until the list is fixed. The `a` and `b-top` tasks are issued together with the list fixed; if one is
reissued to another script the other's proof is void and is issued again (the A proof is the shorter
of the two, so it fits inside the Top's time). A speculative duplicate of a Top is issued as an
(`a`, `b-top`) pair with its own list. First verified wins; the list of the pair that verified first
is the node's.

Pools keep no books: they relay tasks from ycashd to miners and submit block and bundle; every prover
is paid by consensus at its own script, per proof. A node with no configured payout leaves its
records unclaimed (the includer keeps the pay).

**What consensus does not pay (SPEC-210).** Consensus pays work units, the same at every level, and
only for proofs in the published tree. (i) *Critical-path tasks* (the upper levels, and a Top whose
Internal proofs are in flight) are placed by measured proof time and latency, not priced: the miners
that get them earn more tasks a second. (ii) *Speculative duplicates that lose* are not in the tree
and have no record. A bundling node or pool that wants duplicates and reserved provers MAY pay a
**standby payment** from the includer's own part of the fees (at least 387‰ of `p`, with unclaimed
pay and residue, §13.3.3), as an output in the free coinbase head or off chain, under a policy it
declares; it is a pool's promise and no consensus rule, like the pool fee.

**The coinbase templates.** `getblocktemplate`, `getcoinbasetemplatefor` and `getbundletemplate` MUST
carry **the record run and the Yellowback quote tag together**: the tag (v1 36 bytes, v2 50 bytes) in
the `scriptSig` after the height push, the run as the last outputs, the miner, YDF and pool-fee lines
before it. They carry an explicit **pool-fee field** (permille, script, amount) and the base components
(subsidy, fund, Yugen income, fees) so a miner on a direct-payout job (yolo paired jobs, solo) checks
its own output; the pool fee is its own coinbase line, outside consensus (§13.3.12), and explorers show
it as "declared". The coinbase-does-not-fit check of the templates covers the head; the run's bytes are
in W5. **W5's coinbase term counts only the run's outputs, never the `scriptSig` tag** (§16.2): the
tag's bytes are in the coinbase, inside the assemblers' header-and-coinbase reserve, as before.

**Coordination with the Yellowback price feed (beta4).** Yellowback's quote tag (workspace
`docs/plans/beta4/price-feed.md` §4, tag v2) lives in the coinbase `scriptSig`, whose 2 to 100 bytes are
already tight (template with a v2 tag: 55 used, 45 free; kogany 59; yolo text ≤ 44). 0.5.0 therefore
puts nothing in the `scriptSig`. The tag's payee (a P2PKH or `TX_PQPKH` script, used for Yellowback fee
outputs of users' transactions, not coinbase outputs) may equal a record script: the run output and any
head output stay separate (`coinbase.json` `v2-tag-ydf-pool-fee-records`).

**Phase-2 proven-subtree relay (required before a second pool offers bundle work).** A service bit
`NODE_BUNDLE` and four messages between peers that both set it: `bninv` (announce live proven nodes),
`getbn` (request), `bnode` (the node's encoding with its own payee table, record list included, and its A proof and B Top proof;
the Internal proofs are not relayed, the Top proof stands for them), `notbn` (not
held). A receiver checks, cheapest first: not seen; tip and mode match; encoding well formed (record
scripts per §15.2, a merge of one without records); every leaf in its mempool or every child held and
live; the statement recomputed; one live node per leaf (first seen kept); proof A, then proof B; then
adopts and announces. Records are inside the node, so a foreign prover is paid whoever merges or
includes its node. Anti-DoS per peer and per node (token buckets on bytes and verifications, the
`getdata` retry counted in them), misbehaviour on a bad proof or encoding, parallel verification
(System B's ~100 ms per node, measured, makes a single-core receiver too slow for a full tree in one
block interval; referee revision 5, G6).

