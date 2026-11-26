# References

Part of Yugen. Papers this repository's specification rests on, with the exact
results used and the files that rely on them, and the results that are original here. Kept
since specification 0.3.3; standards cited in the specification text (FIPS 202, FIPS 203, the
Falcon scheme of `yugen-falcon`) are not papers and are cited where they are used.

## Papers

| Key | Entry | Results used | Relied on by |
|---|---|---|---|
| [SG26] | Chad Sharp, Paul Grubbs, "Faster and Smaller Anonymous Credentials from Standardized Signatures", Cryptology ePrint Archive, Paper 2026/2615 (University of Michigan; no venue or year stated on the copy read, the lead architect's file `2026-2615.pdf`). Authors and title taken from the paper's first page. | Protocol 6.5, the spBCS transformation (p. 57): proof salt in every challenge input and stream point, salted leaves, write-back, the random oracle in four parts with injective encodings; Theorem 6.6 (p. 58), part (2), knowledge soundness and its QROM extraction error, and part (3), everlasting zero knowledge (p. 59); the text on p. 58 on the leaf-salt term (each leaf-salt byte beyond the digest divides it by `2^4`) and on p. 59 on what the proof salt sets. Read for 0.3.3 at pp. 57 to 60. | `spec/yugen-protocol.md` Appendix A.3, rules A-9, A-10; `spec/decisions.md` SPEC-121, SPEC-122 |

| [MX23] | Varun Maram, Keita Xagawa, "Post-Quantum Anonymity of Kyber", Cryptology ePrint Archive, Paper 2022/1696 (PKC 2023, as the paper's acknowledgements state); the lead architect's file `2022-1696.pdf`. Authors and title from the paper's first page. | Theorem 2 (§5.1, p. 23: SPR-CCA of round-3 Kyber.KEM in the QROM from IND-CPA and SDS-IND of Kyber.PKE, its disjointness and δ-correctness); Corollary 1 (p. 27: ANO-CCA of Kyber.KEM, via Xagawa, Eurocrypt 2022, Thm. 2.5 of the ePrint version, as cited there); Theorem 3 (p. 27: SSMT-CCA); Corollary 2 (p. 29: SPR-CCA, hence ANO-CCA, of the KEM-DEM hybrid with an SPR-otCCA DEM); Fig. 5 (p. 14: the Kyber transform, `m ← H(m)`, `k ← H'(k̄, H(c))`); Lemmas 5, 6 (p. 15, informal: MLWE). Read for 0.4.4 at pp. 1, 7, 14 to 16, 23, 24, 27 to 29. | `spec/yugen-protocol.md` §10.2, §18.6 (B); `spec/decisions.md` SPEC-182 |
| [GMP22] | Paul Grubbs, Varun Maram, Kenneth G. Paterson, "Anonymous, Robust Post-Quantum Public Key Encryption", Cryptology ePrint Archive, Paper 2021/708 (Eurocrypt 2022, as [MX23] cites it); the lead architect's file `2021-708.pdf`. Authors and title from the paper's first page. | Theorem 2 (p. 9: robustness of a KEM-DEM PKE from a collision-free KEM and an FROB / XROB DEM); §5.4 (pp. 19, 20: anonymity of Saber and Kyber left open because of the nested hash of `c`; the single-hash transform suggested; Theorem 12's strong collision-freeness stated in text to apply to Kyber). Read for 0.4.4 at pp. 1, 8 to 10, 19, 20. | `spec/yugen-protocol.md` §18.6 (B); `spec/decisions.md` SPEC-182 |
| [BLMG21] | Gabrielle Beck, Julia Len, Ian Miers, Matthew Green, "Fuzzy Message Detection", Cryptology ePrint Archive, Paper 2021/089 (no venue stated in the copy). Not read for this specification: cited through `yugen-proofs` `docs/design-private-tag-filtering.md` §2.1, §3.1 and the referee report N-1, which read it (Theorem 13, p. 14; pp. 19, 20). | Option (iii) rejected: FMD2's security under DLOG and Gap-DH (quantum-broken, retroactively). | `spec/decisions.md` SPEC-184; §18.6 (D) |
| [LT21] | Zeyu Liu, Eran Tromer, "Oblivious Message Retrieval", Cryptology ePrint Archive, Paper 2021/1256, revision of 2022-04-14. Not read for this specification: cited through the design study §2.2, §3.2, §4 and the referee report N-1 (§10.1, p. 52; Table 3, p. 53; Conjecture 8.4, p. 47). | Option (iv) deferred: clue 956 B, detection key 129 MB, detector cost, parameters below level 5; privacy without a proof in the statement, so it can be added later with no circuit change. | `spec/decisions.md` SPEC-184; §18.6 (D) |

## Standards read for this specification

| Key | Entry | Results used | Relied on by |
|---|---|---|---|
| [CFP] | NIST, *Submission Requirements and Evaluation Criteria for the Post-Quantum Cryptography Standardization Process* (call for proposals, December 2016), lead architect's file `call-for-proposals-final-dec-2016.pdf` | §4.A.5 "Security Strength Categories" (begins p. 15): the five categories, pp. 16 and 17 (1, 3, 5 key search on AES-128/192/256; 2 and 4 collision search on a 256-bit and a 384-bit hash, e.g. SHA256/SHA3-256 and SHA384/SHA3-384); the gate-count table, p. 18. **Re-read for 0.4's review (SPEC-155)**; earlier 0.4 text used it as the profile record quoted it | `spec/yugen-protocol.md` §18, §18.2; `spec/statement-theorem.md` A1 |
| [FIPS204] | NIST FIPS 204, *Module-Lattice-Based Digital Signature Standard*, August 13, 2024, file `NIST.FIPS.204.pdf` | Appendix D.1 (printed page 54, PDF page 64): a collision attack on SHAKE256 with a 384-bit output limits a category-5 target to category 4 (quoted in §18). **Re-read for 0.4's review (SPEC-155)** | `spec/yugen-protocol.md` §18; `spec/statement-theorem.md` A1 |

From memory, not in the folder, marked where used: FIPS 202, FIPS
203, FIPS 206, BIP-39, Boyle–Gilboa–Ishai (the DPF, through `yugen-pir`), RFC 7748 (X25519, §17.7), the X-Wing hybrid KEM (§17.7, named as the form not
taken; not read), FIPS 202 §6.2 and SP 800-185 (an XOF as a PRG, A-11, as system A's `prg.rs` cites
them). BLAKE3 (A.3) is cited through `yugen-proofs` `docs/decision-b-merkle-hash.md`, which read
`blake3-spec.pdf`; not re-read here. [SG26] Theorem 6.6 (3) is used in §18.4 through the calculator revision 7 and
the referee report §4, not re-read for 0.4.

Cited through other Yugen documents, not re-read for this specification (marked so where cited):
Chiesa, Weissenberg, Yogev, Zheng, ePrint 2026/2863, Theorem 5.2 (the affine combiner's degree
bound behind the true-rate rule, SPEC-124), as `yugen-proofs/docs/design-basis.md` §2a and
`yugen-proof-a/docs/parameters.md` §2.2 cite it.

## Original contributions

| Name | Statement | Where | First commit, date | Support | Review |
|---|---|---|---|---|---|
| Byte-order-separating registry vectors | A mode-1 statement vector whose range-leaf bounds lie around the tag big-endian and not little-endian (`lo = t` with byte 0 lowered and byte 31 set to `ff`, `hi = t` with byte 0 raised and byte 31 set to `00`), and its mirror, a leaf of the tree around the tag little-endian only, so that one valid and one negative vector separate the two orders and a byte-reversed leaf hash | `spec/yugen-protocol.md` §14 (SPEC-112); `yugen-ref/src/vectors.rs` `registry_vectors` | `acbfcf4`, 2026-11-19 | `tools/checker_reverts.py` SPEC-112a, SPEC-112b: each misreading passes the 131 statement vectors of 0.3.2 and fails 0.3.3's; `tools/rule_mutations.py` M23 to M25 caught by the reference's test suite | unreviewed |
| Safety-rule fixes K-2, O-3, I-2 and the incentive region I-3, as specified | `B = CANARY_VALUE` at activation and Theorem V′ as `Σ S = B − X`; the extraction bound over `W(a, E+1)` with `E_m = min(E+1, E''+1)` and the exempt withdrawal; the settlement bounty capped by its sources before it is netted; constraints R1 to R3 normative, the safety parameters provisional pending step 1.7 | `spec/yugen-protocol.md` §13.3.1, §13.3.2, §13.3.4, §13.3.5, §13.3.9; `spec/statement-theorem.md` Theorem V′; `spec/decisions.md` SPEC-127 to SPEC-130 | specification 0.3.4, 2026-11-19 (`4ae1e6b` code and vectors, `643454f` text) | the findings, traces and fixes are the Ycash developers' in `yugen-models` `docs/findings.md` (K-2, O-3, I-2, I-3, at `57b2e08`), checked clean there; here: `safety.json` kinds `funded-note-firing`, `extraction-trace`, `bounty-netting-trace`, `incentive-region` (the last agreeing with `models/horizon.py` `region()` at every vector), Rust tests and mutations M26 to M31, M33, checker reverts K-2, O-3a to O-3c, I-2a to I-2c, I-3 | the findings: reviewed by the models' two checkers; the specification text: unreviewed |
| The unspent funded note in the over-claim (SPEC-131) | With `B` holding `CANARY_VALUE` from activation, the measured over-claim adds `CANARY_VALUE` while `nf*` is unspent, so the unclaimable note never acts as unclaimed honest value and never hides a theft of up to `CANARY_VALUE` | `spec/yugen-protocol.md` §13.3.4, §13.3.9; `spec/decisions.md` SPEC-131 | specification 0.3.4, 2026-11-19 (`4ae1e6b`) | `safety.json` kinds `over-claim`, `canary-value-masking` (without the term a 500 YEC theft before firing pays 2,650 YEC against 2,200 for firing at once); property test `the_funded_note_is_backed_and_never_hides_theft`; mutation M32; checker revert SPEC-131 | unreviewed; not model-checked (asked of the models team) |
| W4's leaf limits derived from the leaf rows (SPEC-132) | `LEAF_PROOF_MAX_A`, `LEAF_PROOF_MAX_B` per system and `LEAF_RESERVE` their sum with the leaf transaction's bytes rounded up to thousands, restated with the rows; the per-system limits as the mechanism that makes the rounding the only margin | `spec/yugen-protocol.md` §2, §7.9, §16.2; `spec/decisions.md` SPEC-132 | specification 0.3.4, 2026-11-19 (`e1af5f7`) | the defect and the rule "`LEAF_RESERVE` := largest certified A leaf + largest certified B leaf + `LEAF_BYTES_RESERVE`, rounded up" are the Ycash developers' in `yugen-proofs` (`docs/decision-security-profile.md` task W-1, original contribution O-53 there; `docs/security-category-referee.md` V17); new here: the per-proof limits in W4 and the single-system claims' limit by system; `bundle_rules.json` kind `leaf-size`, tests `leaf_limits_are_derived_from_the_leaf_rows`, `leaf_parts_within_their_limits_fit_the_reserve`, mutations M34 to M36, checker reverts SPEC-132a/b | unreviewed |

The 0.3.4 rows: Original as far as checked. Sources consulted: `yugen-models` `docs/findings.md`
(where K-2, O-3, I-2 and I-3 first appear) and the papers in the lead architect's reference
folder, by title only (hash functions, proof systems, signatures, credentials):
none treats a shielded pool's turnstile accounting or a canary bounty's incentives, so none is
cited for these rows.

Original as far as checked: it is a test-vector construction, not a cryptographic result; the
sources consulted were the two proof teams' documents (`yugen-proof-a/docs/statement-layout.md`
§9.4, whose registry test is the same property over `registry.json`, and
`yugen-proof-b2/docs/mode1.md`), not the literature. The spBCS byte-level instantiation that
Appendix A.3 records is the Ycash developers' and is recorded in `yugen-proofs/REFERENCES.md` (original
contribution O-27, with `docs/qrom-compilation.md` §2), not here.

### Specification 0.4 (security profile release)

| Name | Statement | Where | First commit, date | Support | Review |
|---|---|---|---|---|---|
| Aligned framed tree nodes at 48 bytes (T1 layout) | The 4-ary node as a framed SHAKE256 call `Yg 00 21 l ‖ 0^11 ‖ c0 ‖ c1 ‖ 0^24 ‖ c2 ‖ c3`, every 48-byte child on a 16-byte cell of its block, separated from every framed call by its `id` | `spec/yugen-protocol.md` §3.1, §6; SPEC-134 | `36ce686`, 2026-11-19 | test `tree_node_calls_are_framed_and_aligned`; vectors `note-path-under-unpadded-node-framing`; mutation M40; checker revert SPEC-134a | unreviewed |
| T1b (binary framed node) | adopted from `yugen-proofs` O-65 (the record's revision 2), not new here; specified with vectors | §6; SPEC-134 | `36ce686` | `statement_t1b.json`, `tree.json` `t1b-*`; mutation M51; revert SPEC-134b | unreviewed |
| Closing the three predictable-root cases by the anchor block hash and the activation bound | as specified (finding F-1 and fix: `yugen-proofs` O-56, the referee's); new here: the canary claims' zero block hash and the bundle anchor entry with the block hash | §7.3, §8.1, §15.1; SPEC-135 | `36ce686`, `d02ec23` | tests `fresh_statements_cover_the_anchor_block_hash`, `anchors_below_activation_are_refused`; `canary-transfer-hash` vectors; mutations M41 to M43; reverts SPEC-135a to c | unreviewed |
| Scheme-in-the-mode-byte encoding for scheme `0x02` | the statement's mode byte `auth_mode + 2(scheme − 1)` carries the scheme into `pi` and every bundle node digest with no new public input; migration heights `H2`, `D2` | §19; SPEC-139 | specification 0.4 text | test `scheme_2_is_refused_until_enabled`; mutations M47, M48; revert SPEC-139 | unreviewed |
| The private-retrieval PRG `H_dpf-prg` | a 66-byte framed SHAKE256 output as BGI16's length-doubling PRG at 256-bit seeds | §17.6; SPEC-142 | `36ce686` | `hash.json` (`dpf-prg`, `dpf-out`) | unreviewed; E5 not re-measured |
| The length-separation table of §3.3 at 0.4's lengths | every unframed SHAKE256 input checked pairwise by first byte and length (stream points 128 and 113, `E_A` 372, `J` 1,600) | §3.3; SPEC-143 | specification 0.4 text | test `registry_lengths_and_length_separation` | unreviewed |

Original as far as checked (sources consulted: the specification 0.3.4, `yugen-proofs`
`docs/decision-security-profile.md` revision 2 and its referee report, `qrom-compilation.md` §2.8,
`yugen-falcon` `docs/circuit-notes.md`, `yugen-pir` `docs/pir-selection.md`; the papers of the
reference folder by title only). The profile itself, the binding classification, the findings
R-1 to R-5 and T1b are the Ycash developers' in `yugen-proofs` (O-49 to O-65 there) and are
recorded there, not here.

### Specification 0.4, the review's fixes (SPEC-146 to SPEC-155)

| Name | Statement | Where | First commit, date | Support | Review |
|---|---|---|---|---|---|
| Byte-32/47 negatives for the 48-byte set | negatives altering byte 32 and byte 47 of every 48-byte public input and every 48-byte value a constraint hashes or compares, so that a 32-byte reading fails | §3.1, §11.3, §14; SPEC-146 | `dccfba3`, 2026-11-19 | 46 statement vectors, `leaf-binding`, `transfer-hash-binds-48`; mutations M52 to M60; reverts SPEC-146a to f | the finding is the review's M1 (`yugen-review`); the vectors unreviewed |
| The precomputed side of a 32-byte statement-layer collision | only the published side is fresh; `2^(256−k)` online with `2^k` stored; an `E_A` canary collision is a pause switch at `2^128` | §15.3, §18.2, §13.2.1, A.1; SPEC-147 | `d999552`, 2026-11-19 | argument only | the review's M4 and N1 (`yugen-review`); this text unreviewed |
| Fee budget per window | `Kf` of fee income a window, the rest to the canary reserve, the bound's `Σ Kf` | §13.3.3, §13.3.5; SPEC-148 | `dccfba3`, 2026-11-19 | `yugen-models` `fees` (the models' O-4 and its fix, theirs); `fee-outflow*` vectors, test `fee_outflow_pays_at_most_kf_a_window`, M61 to M63, SPEC-148a to d | the models' check; this specification's text unreviewed |
| One consensus mode per scheme | `P8 = auth_mode[scheme] + 2(scheme − 1)` with per-scheme modes, so two schemes' circuits of different modes are live together | §11.1.1, §19; SPEC-150 | `dccfba3`, 2026-11-19 | eight `prechecks.json` entries; test `scheme_mode_bytes_are_never_replayed_across_schemes`; M64, M65, SPEC-150a | the defect is the review's S1; the fix unreviewed |
| Hybrid transport key with the ML-KEM ciphertext hashed | `H_transport-kem(ss_M ‖ ss_X ‖ ct_M ‖ ct_X ‖ pk_X)` | §17.7; SPEC-151 | `dccfba3`, 2026-11-19 | `transport-key` vectors (ML-KEM part against kyber-py); test `transport_key_binds_every_input`; M67, M68 | unreviewed |
| Reorganisation rules under F-1 | mempool eviction by anchor height, wallet re-sign and re-prove with the same `nf_1` | §8.4; SPEC-154 | `d999552`, 2026-11-19 | argument only | unreviewed |

Original as far as checked (sources consulted: the review `yugen-review/spec-0.4-review.md`, where
M1, M4, S1 and S6 first appear; `yugen-models` `docs/findings.md` for O-4; `yugen-proofs`
`docs/decision-b-merkle-hash.md` and `qrom-compilation.md` §2.8 for the Merkle hash, which this
specification adopts and does not originate; system A's `prg.rs` for the salt sources, adopted;
the papers of the reference folder by title only: none treats these consensus rules). The hybrid
combiner's general form is folklore of hybrid KEMs (from memory, X-Wing not read); what is
original is only the choice and layout.

### Specification 0.4.1 (the models' findings against 0.4, SPEC-156 to SPEC-162)

| Name | Statement | Where | First commit, date | Support | Review |
|---|---|---|---|---|---|
| Fee budget per block (O-5 and its fix) | `kf = floor(Kf / OUTFLOW_WINDOW)` a block, `p = min(x, kf)`, no window counter; under one budget a window the first block's miner takes every later miner's fee income | §13.3.3, §13.3.5, §13.3.2; SPEC-156 | finding and fix: `yugen-models` `7b28562` (`docs/findings.md`, O-5), 2026-11-19; here `5aa0b90`, `c122e09`, 2026-11-19 | the models' `Fees04` (per block) and `FeeIncentive`, both checkers clean; here `safety.json` `fee-outflow`, `fee-outflow-window`, `fee-budget-trace`, tests `fee_outflow_pays_at_most_kf_a_block_and_kf_a_window`, `o5_no_block_spends_another_blocks_fee_budget`; M61, M71; reverts SPEC-148a, b, d, O-5a to d | the models' two checkers; this text unreviewed |
| The fee constraint and the provisional 250 | `OUTFLOW_FEE_PERMILLE ≥ 1000 × F_h / K`; the forger's rate `K(1 + permille/1000)`; `F_h` read per block under the budget per block (new here) | §13.3.1; SPEC-158 | the models' recommendation at `7b28562`; here `c122e09` | `fee-budget` vectors, test `fee_budget_thresholds_at_provisional_values` (581/582 at `BASE_FEE`, 72/73 at `8 × BASE_FEE`); M72; reverts SPEC-158a, b | unreviewed |
| Canary pause keeps the cool-down (P-2 and its fix) | a single-system canary pause leaves `cool_end` unchanged | §13.3.7; SPEC-157 | `yugen-models` `7b28562`; here `5aa0b90`, `c122e09` | the models' `PauseSwitch`, clean with and without a second-system claim; `pause-canary-trace`, proptests `canary_pause`, `p2_canary_never_makes_the_cool_down_refuse_miners`; M73; revert P-2 | the models' two checkers; this text unreviewed |
| The pause switch per release | a release that clears a system's record changes its transport or `BRANCH_ID`; a held claim fires within `ANCHOR_WINDOW` of its chosen anchor height | §13.2.1; SPEC-162 | the models' proposed text at `7b28562`; here `c122e09` | the models' `pauseswitch` (per-epoch bound); the anchor-height binding argued, not modelled | unreviewed |
| The forging miner's window (A-1) | `ANCHOR_WINDOW + REORG_DEPTH_MAX − 1` = 194 honest blocks for a miner that can win a reorganisation, 95 otherwise; statements stay fresh | §7.3, §18.1; SPEC-160 | `yugen-models` `7b28562`; here `c8ae300`, `c122e09` | the models' `Withhold`, attained at `Wa` 2 to 4, `R` 0 to 3; `anchor.json` `forgery-window`, `forgery-window-trace`; test `a1_forgery_window_in_honest_blocks`; M75, M76; reverts A-1a, b | the models' two checkers; this text unreviewed |
| The wallet's dropped rule from the anchor block hash (A-2) | dropped when off-chain and the chain's block at the anchor height differs, or expired, whatever a mempool shows; wait while no block exists at that height (the wait is new here) | §8.4; SPEC-159 | `yugen-models` `7b28562`; here `c8ae300`, `c122e09` | the models' `Anchor` without the mempool rule; `anchor.json` `wallet-dropped`; test `a2_wallet_judges_dropped_by_the_anchor_block_hash`; M74; revert A-2 | the models' two checkers; this text unreviewed |
| The drain rate `K + Kf` (O-6) | text correction | §13.3.10, §18.1; SPEC-161 | `yugen-models` `7b28562`; here `c122e09` | the models' attainment configuration; `fee-budget` field `forger_rate_per_window`; revert O-6 | the models' two checkers |

All seven rows rest on the step 0.7 models' findings, which are the Ycash developers' and are
recorded as original contributions in `yugen-models` `REFERENCES.md` (`cba3912`); what is new here
is the specification text, the vectors and the two refinements marked "new here". Original as far
as checked (sources consulted: `yugen-models` `docs/findings.md` at `4a24550`, and, as those findings record, the
papers of the lead architect's reference folder by title and abstract: none treats outflow caps,
fee budgets, anchor windows under reorganisation or pause rules; that check was the models
team's and was not repeated here). Selfish mining and the Nakamoto race are
folklore of proof-of-work, cited from memory and not re-read; nothing here rests on a derivation
from them.

### Specification 0.4.2 (the models' re-check of 0.4.1 and two rulings, SPEC-163 to SPEC-169)

| Name | Statement | Where | First commit, date | Support | Review |
|---|---|---|---|---|---|
| The release rule by `BRANCH_ID` (R-1 and its fix) | a canary record is cleared only at a network upgrade's activation height, every upgrade has a new `BRANCH_ID`, so no claim held from before an upgrade is valid after it; an anchor-height floor does not suffice | §13.2.1; SPEC-163 | finding and fix: `yugen-models` `e3ea507` (`docs/findings.md`, re-check at 0.4.1, question (c)), 2026-11-19; here `9f1b6ca`, 2026-11-19 | the models' `ReleaseRule`, clean under the rule, failing under the two others, both checkers; here `canary-release-trace`, test `r1_upgrade_refuses_every_claim_held_from_before_it`; M81; reverts R-1a, b | the models' two checkers; this text unreviewed |
| The re-arm at a clear (new here) | the clear re-arms the canary ("accepted since the last clear"); the mempool and undo statements; the recursion records; the identifier in effect at the block's height | §13.2.1, §13.2.2, §7.2, §13.3.2; SPEC-163 | here `9f1b6ca` | `system-canaries` `released-system-claimed-again`; M82; revert SPEC-163, SPEC-163b | not model-checked; unreviewed |
| The reserve re-armed (new here) | at a clear `unfired` rises by one and the upgrade funds `Rc` up to `unfired × BOUNTY_AT_CLAIM`, at most one `BOUNTY_AT_CLAIM` a canary | §13.3.4; SPEC-164 | here `9f1b6ca` | `canary-reserve-rearm`; test `reserve_rearm_keeps_every_unfired_claim_payable`; M83, M84; reverts SPEC-164a, b | not model-checked; unreviewed |
| The wallet's resubmission (A-3 and its fix) and the re-make of every version | a waiting wallet resubmits a valid transfer that no mempool holds; it re-makes a payment only when every version is dropped | §8.4; SPEC-165 | `yugen-models` `e3ea507`; here `9f1b6ca` | the models' `Anchor` with the fix, clean with and without the node's mempool rule; `wallet-dropped` `resubmit`, `wallet-remake` (new here); test `a3_…`; M85 to M87; reverts A-3, SPEC-165 | the models' two checkers; `wallet-remake` unreviewed |
| The fee constraint per block of income | `kf + af ≥ x_h`, `x_h` the fee income of the fullest design block | §13.3.1; SPEC-166 | the models' question (a) at `e3ea507`; here `9f1b6ca` | `fee-budget` | unreviewed |
| The fee excess counted to `G` (option (v)) | `e = min(x − min(x, kf), af, K − G)`, counted to `G`, `φ` 500; forger's rate `K + Kf` unchanged | §13.3.5; SPEC-167 | `yugen-models` `e3ea507` (`docs/fee-budget-options.md`), adopted by the lead architect 2026-11-19; here `9f1b6ca` | the models' `Fees04` `gcap` (187,014 states, both checkers) and `FeeOptions` (v); here `fee-outflow`, `fee-fill`, `fee-excess-trace`, tests `v_fee_*`; M77 to M80; reverts SPEC-167a to f | the models' two checkers; the order on `G` and the maturity trigger's reading new here, unreviewed |
| V-3 | the `on-chain` vector at the committed hash; vectors for A-3 and R-1 | §14; SPEC-169 | `yugen-models` `e3ea507`; here `9f1b6ca` | `check_vectors.py` refuses 0.4.1's `on-chain` vector | the models' `Vectors` (to re-check) |

Every row rests on the step 0.7 models' re-check, which is the Ycash developers' and is recorded in
`yugen-models` `REFERENCES.md` (`04640a7`); what is new here is marked "new here". Original as far
as checked (sources consulted: `yugen-models` `docs/findings.md` and `docs/fee-budget-options.md` at
`890fe58`, and, as those record, the lead architect's reference folder by title and abstract; that
check was the models team's and was not repeated here). SPEC-168 is not a contribution of this
repository: its counts are the soundness calculator's revision 9 (`yugen-proofs`
`docs/decision-qrom-counting.md` revision 1, `a214558`), resting on [SG26] Theorem 6.6 (2) (p. 58) and
Definitions H.3 (p. 128) and H.4 (p. 129) as that record reads them from the paper (not re-read for
0.4.2). The Johnson candidates rest on DKT26 (Cryptology ePrint Archive, Paper 2026/2056, as the
record cites it; **not read for this specification**, authors and title not taken from the paper).

### Specification 0.4.3 (the models' re-check of 0.4.2 and the ruling SQ-54, SPEC-170 to SPEC-175)

| Name | Statement | Where | First commit, date | Support | Review |
|---|---|---|---|---|---|
| The maturity trigger less the fee excess (M-1 and its fix) | the trigger reads the gross outflow less the fee excess counted to `G`; with the excess counted, sustained fee load alone kept `M` doubled | §13.3.5; SPEC-170, SPEC-167 amended | finding and fix: `yugen-models` `07eb594` (`docs/findings.md`, re-check at 0.4.2), 2026-11-19; here `e711730`, `fce3070`, 2026-11-19 | the models' `FeeQueue` (fix clean, 23,944 states) and `FeeForger` (both readings clean), both checkers; here `maturity-trigger`, test `m1_m2_…`; M88; revert SPEC-170 | the models' two checkers; this text unreviewed |
| The trigger's window pinned down (M-2 and its fix) | the `OUTFLOW_WINDOW` blocks before the output's block, `B` at its start, a served entry's output created when served | §13.3.5; SPEC-171 | `yugen-models` `07eb594`; here `e711730` | the models use this reading; here `maturity-trigger` at the boundaries; M89, M90; reverts SPEC-171a, b | the models' reading; the boundary vectors new here, unreviewed |
| The honest exit delay after M-1's fix (new here) | a withdrawal queued by the excess, the trailing outflow less the excess at or below the trigger, is spendable within 1,151 + 1,152 = 2,303 unpaused blocks; one not queued within 1,152 | §13.3.5; SPEC-170 | here `fce3070` | derived from §13.3.5 with the models' bound `Wn(n + 1) + 2M` (`HonestDelayBounded`, both readings) | not model-checked; listed for the models team |
| Conservation with later upgrades' funding (R-2) | conservation counts each upgrade's activation funding | §13.3.4; SPEC-172 | `yugen-models` `07eb594`; here `fce3070` | the models' `Upgrade` conservation invariant | the models' two checkers |
| Re-make by transfer (A-4) | a transfer is made again when every version with its `nf_1` is dropped; a payment is judged transfer by transfer | §8.4; SPEC-173 | `yugen-models` `07eb594` (argued); here `e711730` | `wallet-remake-transfers`, test `a4_…`; M91; revert SPEC-173 | argued by the models; vectors new here, unreviewed |
| The floor alone (V-4) | the anchor-height floor's traces keep `BRANCH_ID`, and held claims then pause or freeze | `safety.json`; SPEC-174 | `yugen-models` `07eb594`; here `e711730` | the models' `vectors.release_trace` `floor_alone`; test `v4_…`; M92; revert SPEC-174 | the models' `Vectors` (to re-check) |

SPEC-175 is not a contribution of this repository: the claim's basis is the lead architect's ruling
(plan decision SQ-54), every figure is the soundness calculator's (`yugen-proofs`
`docs/decision-qrom-counting.md` §7, revision 10.1, `2a00109`), and the best attack found and the
conditions are the referees' (`docs/rev10-referee.md` §4, §7; `docs/tree-extraction-referee.md` §0,
§3.2, Lemma QC, Original as far as checked by that referee). [CFP] §4.A.5 pp. 16 to 18 is as re-read
for 0.4 (SPEC-155). [SG26] Theorem 6.6 (2) (p. 58) and Theorem I.16 (1) are used as those records
read them; **neither was re-read for 0.4.3**. Theorem TE (`docs/lemma-tree-extraction.md`) and
Theorem D (`docs/lemma-d-duplicate-openings.md`) are the Ycash developers' (Original, 2026), refereed
with conditions in `yugen-proofs`. Original as far as checked for the rows above (sources consulted:
`yugen-models` `docs/findings.md` at `07eb594`, which records the models team's check of the
reference folder by title and abstract; not repeated here).

Added for 0.4.4 (2026-11-19, branch `v0.4.4`):

| Name | Statement | Where | First commit, date | Support | Review |
|---|---|---|---|---|---|
| Per-payment request tags with a whole-slice holder scan (SPEC-176) | `itag = trunc_6(PRF_tag(k, LE32(asset) \|\| nf_1 \|\| j))`, the incoming index a slice served whole, no count: no one without `k` links two payments to one request | `spec/yugen-protocol.md` §7.6, §9.3, §17.1 | `e30bd0b`, 2026-11-19 | `request.json` `second_payment`, `host_index.json` `itag-slice`, test `l1_per_payment_tags_and_l2_fixed_sync_counts`, M93, reverts SPEC-176a, b | unreviewed. Original as far as checked (sources consulted: the papers in the reference folder by title; trial scanning per recipient is long-standing practice, from memory) |
| Fixed retrieval pattern per sync (SPEC-177) | every sync: whole downloads, exactly 8 path and 2 address queries real or cover, excess carried, schedule independent of activity | §17.8 | `e30bd0b`, 2026-11-19 | `host_index.json` `sync-queries`, M94, M95, revert SPEC-177; models check owed | unreviewed. Adapted from R-25's fix (`yugen-review`); cover traffic is long-standing practice (from memory) |
| What carries over of [MX23] / [GMP22] to Yugen's ML-KEM-1024 packages (SPEC-182) | the differences enumerated in §18.6 (B) | §18.6 (B) | `e30bd0b`, 2026-11-19 | reading of the two papers | unreviewed |

Added for 0.4.5 (2026-11-20, branch `v0.4.5`):

| Name | Statement | Where | First commit, date | Support | Review |
|---|---|---|---|---|---|
| The slim slice (SPEC-184) | the request tag keyed by the public `n_j = trunc_8(H_nonce(nf_1 \|\| j))`; wallets download `itag \|\| n_j` (14 bytes) per output and fetch matched slots by two-host DPF under a fixed `SYNC_SLOT_QUERIES` | §7.6, §9.3, §17.1, §17.8 | `yugen-proofs` `d53ea58` (design study §5); here branch `v0.4.5`, 2026-11-20 | `host_index.json` `itag-slice`, `slot-queries`; test `slim_slice_scan_fair_slot_queries_and_fetched_checks`; M96, M97, M103; reverts SPEC-184a to d | refereed: `yugen-proofs` `docs/slim-slice-referee.md` (`f7ca82e`), pass with conditions; decision record `docs/decision-request-tag-retrieval.md` (`1258ac6`). Original as far as checked (sources consulted there: [BLMG21], [LT21], `pir-selection.md`; compact per-output scan records are long-standing practice, from memory) |
| Slot window, fair carry queue, flood flag, fetched-slot checks (SPEC-185 to SPEC-187) | one nine-slice DPF database per sync; requests served in turn; flooded requests flagged; `n_j`, position and `H_slim` checked | §17.1, §17.8 | the referee's M-1, M-2, m-2 (Original, the Ycash developers, 2026); here `v0.4.5` | `slot-window`, `slot-flood`, `slot-queries`, `itag-slice.fetched`; M98 to M102, M104; reverts SPEC-185 to SPEC-187 | unreviewed beyond the referee report |
| Sync-session rules (SPEC-188 to SPEC-191) | queries first for needs pending at the session's start; posts in their own sessions over an anonymising transport; a fixed bucket-list count; the backlog wait | §17.8 items 1 to 3, 6; §18.6 (F) | `914663b`, 2026-11-20 | `sync-order`, `addr-slots`, `post-session`, `backlog-delay`; M105 to M109; reverts SPEC-188 to SPEC-191 | Adapted from `yugen-models` `docs/findings.md` P-1 to P-5 (`ac8e5c4`; Original, the Ycash developers, 2026); unreviewed beyond the model |

### Specification 0.4.9 (the bundle tree shape 4/4/5, SPEC-201)

Written at 0.5.1 from the 0.4.9 CHANGELOG entry and decision SPEC-201; the documents named were not
re-read. No paper was used for 0.4.9.

| Source | What is used | Where | Label |
|---|---|---|---|
| `yugen-proofs` `docs/decision-tree-shape.md` §5, `docs/design-tree-shape.md`, `docs/tree-shape-referee.md` (conditions 2, 7, 8), `docs/design-b-aggregation.md`, `docs/lemma-tree-extraction.md` rev 5.3 | the shape 4/4/5 and its reasons; no fixed-arity padding; `MAX_TREE_PROOFS` kept so no row is re-certified | §2, §15.2, §15.3 (BC-1, BC-3, BC-4) | project documents (the Ycash developers) |
| `yugen-proofs` `docs/b-internal-node-referee.md` (through SPEC-198) | System B's internal arity-2 nodes under `H_int` (`0xbf`), B-private | §3.2, §15.3 | project document |

| Name | Statement | Where | First commit, date | Support | Review |
|---|---|---|---|---|---|
| The tree shape 4/4/5 (SPEC-201) | sub-bundles of at most 4, merges of at most 4, at most five merge levels: 4,096 transfers and 5,461 proofs; the earlier bounds kept and unreachable | §2, §15.2, §15.3 | `30740bf`, 2026-11-20 | `bundle.json` `tree-shape`; M122 to M125; reverts SPEC-201a to d | lead architect's decision (`decision-tree-shape.md` §5); referee conditions as cited. Original (the Ycash developers, 2026) |

### Specification 0.5.0 (bundle mining, SPEC-202 to SPEC-206)

Written at 0.5.1 from the 0.5.0 CHANGELOG entry and decisions SPEC-202 to SPEC-206; the documents
named were not re-read. No paper was used for 0.5.0.

| Source | What is used | Where | Label |
|---|---|---|---|
| the bundle-mining design study, decision record and referee reports (project documents, not published) | pay by measured work times fee density; a record on every node; the coinbase run; W5's term; the pool fee outside consensus | §13.3.3, §13.3.12, §15.2 to §15.4, §16.2, Appendix B | project documents (the Ycash developers) |
| Ycash `Solver` and `ref/ycash/src/consensus/consensus.h:26` (as SPEC-203 cites them) | the three payout templates; the 20,000 block sigop limit | §15.2 | Adapted (exact templates in place of any standard script) |
| Bitcoin's `inv` / `getdata` relay | the phase-2 proven-subtree relay messages | Appendix B | Adapted; the design (R5.7) cites it from memory, not read here |
| workspace `docs/plans/beta4/price-feed.md` §4 (quote tag v2) | why nothing is put in the coinbase `scriptSig` | §13.3.12, Appendix B | project document |
| `yugen-proof-b2` `bench/results/f2-t1b-b-20261120T1212Z.txt`; `yugen-proof-a` `bench/results/f2-t1b-20261120.txt` | System B indifferent between T1 and T1b; System A about 12 % more committed words with T1b | §2, §6 (SPEC-206) | measured |

| Name | Statement | Where | First commit, date | Support | Review |
|---|---|---|---|---|---|
| Provers' pay by work and fee density (SPEC-202) | `POT_b = floor(600 F_b / 1000)`; `u_n = floor(w_n F_n 2^16 / L_n)`; `pay = floor(POT_b u_n / U_b)`, exact in integers; unclaimed pay and residue to the includer | §13.3.3 | `62fab6c`, 2026-11-20 | `safety.json` `host-fees`; M126 to M131 | referee revisions 4, 5 as cited. Original (the Ycash developers, 2026); per proof since 0.5.1 (SPEC-209) |
| Exact payout templates (SPEC-203) | a record script is empty or exactly P2SH, P2PKH or `TX_PQPKH` | §15.2 | `62fab6c`, 2026-11-20 | `bundle.json` rejections; M133, M134 | Adapted from Ycash's standard script kinds |
| The coinbase record run (SPEC-204) | the last `r` transparent outputs, first-paid order, one output a script, a free head, nothing in the `scriptSig`, no consensus pool fee | §13.3.12 | `62fab6c`, 2026-11-20 | `coinbase.json`; M135 to M138 | referee revision 5 (G1 to G3). Original (the Ycash developers, 2026) |
| W5's coinbase term (SPEC-205) | `9 + len(s)` per script a bundle pays first with a positive value | §16.2 | `62fab6c`, 2026-11-20 | `weight.json`; M139 | Original (the Ycash developers, 2026) |
| `TREE_HASH` = T1 (SPEC-206) | the choice between two specified shapes, from measurement | §2, §6 | `62fab6c`, 2026-11-20 | the two measurements above | a parameter choice, not a construction |

### Specification 0.5.1 (pay per proof, SPEC-207 to SPEC-212)

**Sources used** (no paper was read for 0.5.1; published work is cited through the project documents
named, and is marked so):

| Source | What is used | Where | Label |
|---|---|---|---|
| Prover-market design notes of the miner-prover developers (private) | the unit of work is one node proof; System A stays one job; a critical-path multiplier and losers' 10 % (not adopted in consensus) | SPEC-207, SPEC-210, SPEC-212; §13.3.3, §15.2, Appendix B | project document (private); its own sources below |
| Measurements supplied by the miner-prover developers (private) | System B node-proof means on one GPU, 6 host cores: 1.755 / 1.860 / 2.036 / 2.036 s (sub internal / sub top / merge internal / merge top) | `WORK_BI_S`, `WORK_BT_S`, `WORK_BI_M`, `WORK_BT_M` (§13.3.1) | measured (provisional; to be re-measured on the reference card before activation) |
| The same developers' end-to-end task records (private) | the same four means as task records; the task graph (a node of 3 or 4 inputs: two internal and a top proof; of 1 or 2: one internal and a top); 502 jobs and 1,503 B proofs for 1,500 payments; System A 0.85 s a job (one reported figure, no spread) | §15.2 slot table, §16.2 sizing, `WORK_A` | measured (B), one reported figure (A) |
| The same developers' verifier-size study (private) | the four System B node kinds share one constraint-system shape (the reason the B weights are taken not to depend on the input count) | SPEC-209 | project document (private); an assumption here until measured per count |
| `yugen-proof-b2` `src/bvirt.rs` (`split`, `commit_cells`, `commit_leaves`, `top_statement_rec`) at `0a666b2` | the canonical split `k_L = min(k, 2)`; the layout of `H_int` bodies (for the CHANGELOG's circuit notes) | §15.2, CHANGELOG | project code |
| the bundle-mining design and decision record (not published) | 0.5.0's pay rule (adapted per proof); System A's CPU times linear in the leaves (the reason `WORK_A` is scaled linearly) | SPEC-209 | project document |
| J. Dean, S. Ghemawat, "MapReduce: Simplified Data Processing on Large Clusters", OSDI 2004, §3.6 (backup tasks) | speculative duplicates, as the prover-market design D-5 adapts them; here only named as what consensus does not pay | SPEC-210, Appendix B | Published; cited through the prover-market design §9, not read for this specification |
| C. Gray, D. Cheriton, "Leases: An Efficient Fault-Tolerant Mechanism for Distributed File Cache Consistency", SOSP 1989 | leases on tasks (Appendix B's "reissued" tasks) | Appendix B | Published; cited through the prover-market design §9, not read |
| T. C. Hu, "Parallel Sequencing and Assembly Line Problems", Operations Research 9(6), 1961; R. L. Graham, "Bounds on Multiprocessing Timing Anomalies", SIAM J. Appl. Math. 17(2), 1969 | critical-path-first scheduling behind TP-3 | Appendix B (TP-3 kept) | Published; cited through `yugen-proofs` `docs/design-transfer-pipeline.md`, not read |
| Ycash `ref/ycash/src/consensus/consensus.h:26` (`MAX_BLOCK_SIGOPS` 20,000), as SPEC-203 cites it | the block sigop limit the run's worst case is held against | §13.3.12, §16.2 | project code (Zcash lineage); cited through SPEC-203, not re-read |

**Original contributions**

| Name | Statement | Where | First commit, date | Support | Review |
|---|---|---|---|---|---|
| A payout record per proof (SPEC-207) | a record node carries one record per proof in fixed slots `A`, `I1`, `I2`, `T`, their number fixed by the input count | §15.2, §15.4 | `0b091fc`, 2026-11-23 | `bundle.json` `a-record-per-proof`, rejections; test `record_slots_and_cells`; M140 to M142 | unreviewed. Original (the Ycash developers, 2026); relates to 0.5.0's one record a node (SPEC-202). Sources consulted: the prover-market design, the 0.5.0 design and referee reports |
| The node-recs cell and BC-6 (SPEC-208) | `attr = H_node-recs` over four record cells; proofs below a node's final proof state their own cell and the final circuit opens `attr`, so no party can re-attribute a verified proof and both systems prove one `bstmt` | §15.3 | `0b091fc`, 2026-11-23 | `statement-differs` (four new), M131, M143, M144; **no circuit implements BC-6 yet** | unreviewed. Original as far as checked (sources consulted: `yugen-proof-b2` `bvirt.rs`, `yugen-proofs` `docs/b-internal-node-referee.md` by reference only) |
| Per-proof work weights (SPEC-209) | pay per record by a weight per proof kind, in units of 0.05 s of reference-card time | §13.3.1, §13.3.3 | `0b091fc`, 2026-11-23 | `safety.json` HF-1 to HF-10; M145 to M150 | unreviewed. Adapted from SPEC-202 (weights per node); the values are provisional measurements |
| No consensus level weight; standby payments as policy (SPEC-210) | depth is no checkable proxy for urgency; losers are outside the tree | §13.3.3, Appendix B | `0b091fc`, 2026-11-23 | argument only | unreviewed. Original (the Ycash developers, 2026) |
| The record-run cap (SPEC-211) | at most 5,460 run entries a block, the records of one full tree, so the run's bytes and sigops are bounded whatever the proofs' sizes | §13.3.12 | `0b091fc`, 2026-11-23 | `coinbase.json` `run-cap`; M151, M152 | unreviewed. Original (the Ycash developers, 2026) |
| The payee table (SPEC-213) | each distinct payout script once in the bundle, in first-use order with no unused entry; a record is a 2-byte index; cells hash the script bytes, so no digest depends on the table | §15.2, §15.3 | `a42d4db`, 2026-11-23 | `bundle.json` `payees` and seven rejections (every `bstmt` unchanged by the table); `weight.json` `capacity`; test `payee_table_and_reindexing`; M154 to M161 | unreviewed. Original (the Ycash developers, 2026); index tables for repeated strings are common practice, no source consulted |
