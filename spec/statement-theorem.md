# What the wallet statement guarantees

This document states what the constraint list of `yugen-protocol.md` §11.3 (C0 to C11) must imply,
and proves each statement on paper from the constraints, the node rules of §7.9 and §13, and
named hash assumptions. **None of it is machine-checked.** §6 says how it is to be formalised in
Lean; until then these proofs are a reviewed argument, and the review plan's requirement of a
machine-checked theorem (R-17) is open.

**Version.** This text is brought to specification 0.4 (SPEC-133 to SPEC-155; the 0.4 review's
item M3): the binding set's 48-byte outputs, the framed SHAKE256-384 tree nodes of both shapes T1
and T1b, the exit registry at depth 40 with 48-byte nodes, `rho` at 48 bytes with the credit-once
rule, and the fresh statements of F-1 (SPEC-135). Where 0.3.4's text said otherwise, the change is
marked "0.4".

Notation follows the specification. A *satisfying instance* is a pair (public inputs P1 to P9,
witness) for which C0 to C11 hold. Theorems are in the "or a collision" form: either the claim
holds, or the satisfying instances and the chain contain two distinct inputs that one of the
framed hashes maps to the same output, which the witness lets anyone compute. A forger that
breaks a theorem therefore breaks an assumption below, with no loss.

## 1. Assumptions

- **A1 (collision resistance of the framing).** For each registry identifier `id`, it is
  infeasible to find two distinct bodies of the registered length (or two distinct variable
  inputs) with equal output, **the output read at the identifier's registered length** (§3.1,
  §3.2): 48 bytes for the binding set (`nkc`, `cm`, `rho`, `leaf`, `node`, `node-b`,
  `yugen-empty`, the canary roots, `reg-leaf`, `reg-node`, `reg-empty`, `transfer`), 32 bytes for
  every other identifier. For a 48-byte identifier A1 is collision resistance of SHAKE256 at a
  384-bit output (generic cost `2^192`, NIST category 4 by [CFP] §4.A.5 p. 17 and [FIPS204]
  Appendix D.1, as `yugen-protocol.md` §18 cites them); for a 32-byte identifier, at a 256-bit
  output (`2^128`). Because the identifier is a byte of the SHAKE256 input (§3.1), A1 also gives:
  no output of one identifier equals an output of another of the same length, except with a
  collision of SHAKE256 itself; outputs of different lengths are never compared (§3.1: a 48-byte
  value is compared on all 48 bytes, SPEC-146). **0.4:** all three tree-node identifiers, `0x21`
  (T1), `0x2c` (T1b) and `0x74` (the registry), are framed SHAKE256 calls separated from every
  other framed call by their identifier byte and from each other's levels by the level byte
  (SPEC-134); 0.3's SHA3-256 node and its padding-domain argument are retired. We use A1 in this
  combined form, per identifier at its output length.
- **A2 (preimage resistance).** Given an output of `H_rk`, `H_auth`, `H_yugen-canary` or
  `H_canary-auth`, finding a preimage is infeasible. A2 is needed only for authorization and the
  canary (§4, §5).
- **A3 (Falcon unforgeability).** Under the coefficient-form verifier F2 to F5 (§11.4), it is
  infeasible to produce `(r, s2)` accepted for a digest `m` the key holder never signed. This is
  EUF-CMA of round-3 Falcon-512 for the superset verifier; §11.4 argues why the superset gives a
  forger nothing (the norm bound is the security condition, the byte encoding is not).
- **A4 (proof soundness).** A transfer is accepted only with a satisfying instance whose public
  inputs the verifier computed from the transfer (§11.1). This is what the two proof systems
  provide; it is the subject of their own soundness arguments, not of this document.
- **A5 (node rules).** Nodes enforce §7.1 decoding, §7.9 rules 1 to 7, §8, §13.1.3 and §13.3.2;
  in particular every nullifier of an applied transfer or accepted exit is added to the
  nullifier set, and a transfer with a nullifier already in the set is not applied.

The tree facts used throughout:

- **Lemma T (Merkle binding), for both shapes of `TREE_HASH` (0.4, SPEC-134).** Let the tree be
  T1 (4-ary, depth `D = 20`, node identifier `0x21`, node body `l || 0^11 || c0 || c1 || 0^24 ||
  c2 || c3`) or T1b (binary, depth `D = 40`, identifier `0x2c`, body `l || 0^11 || a || b`), with
  48-byte nodes. If `Root(H_leaf(x), pos, path) = Root(H_leaf(x'), pos, path')` with `pos < 2^40`
  and `x ≠ x'`, or with the leaf at `pos` of a tree `T` not equal to `H_leaf(x)`, then a collision
  of the node call or of `H_leaf` (at 48 bytes) is computable. *Proof.* Walk up from level 0. At
  level `l` both sides compute the node call `Hnode(l, children)` (§3.1), whose body is an
  injective function of `(l, children)`: the level is byte 0 and the zero bytes are fixed, so
  equal bodies mean equal children; equal outputs with unequal inputs are a collision of the
  node call. If all inputs are equal up to level `D`, the level-0 values are equal: `H_leaf(x) =
  H_leaf(x')`, a collision of `H_leaf` if `x ≠ x'`. For the second form, replace the right side
  by the tree's own nodes; an unfilled position holds `E_0 = H_yugen-empty()`, and `H_leaf(x) =
  E_0` is a cross-identifier collision (A1). The level byte makes the walk length fixed: an
  internal node cannot be presented as a leaf because a leaf value is an `H_leaf` output and an
  internal value a node-call output (A1). Position: in T1 the digit `g_l = (pos >> 2(l−1)) & 3`
  and in T1b the bit `(pos >> (l−1)) & 1` use exactly the 40 bits that C2 allows, so `pos` is
  determined by the path shape; a circuit that places the current value by selectors needs them
  constrained to the digit or bit (`yugen-protocol.md` §6, SPEC-147), else the leaf can drop out
  of the node and the lemma's walk does not start. The two shapes are different functions with
  different identifiers; only the one `TREE_HASH` names is in use, so a path of one shape is never
  checked against a root of the other. ∎
- **Lemma R (registry binding).** The same argument for `RegRoot`, `H_reg-node` (`0x74`, framed,
  body `l || 0^11 || left || right`, 0.4), `H_reg-leaf`, `H_reg-empty`, all at 48 bytes, binary,
  depth 40 and `rpos < 2^40`. ∎
- **Lemma C (commitment binding).** If `H_cm(a) = H_cm(a')` with `a ≠ a'` that is a collision
  (A1). So a commitment `cm` has at most one opening `(asset, v, auth, nkc, rho, rcm)` that
  anyone can exhibit; we write `open(cm)` for it and `val(cm)` for its value. ∎

## 2. Nullifier uniqueness per note

**Theorem N.** For every commitment `cm` in the note tree, all satisfying instances that spend a
note with commitment `cm` (a spend `i` with `dummy_i = 0` and `cmin_i = cm`) have the same
`nf_i`, and no satisfying instance has a dummy spend `i` with `nf_i` equal to it.

*Proof.* Let two real spends open `cm`: `cmin = H_cm(LE32(0) || LE64(v) || auth || nkc || rho ||
rcm)` with `nkc = H_nkc(nk)`, and the same for the primed values. By Lemma C the two openings are
equal: `nkc = nkc'`, `rho = rho'`. By A1 on `H_nkc`, `nk = nk'`. C4 gives
`nf = PRF_nf(nk, rho || cm) = PRF_nf(nk', rho' || cm) = nf'`. A dummy spend has
`nf_i = H_nf-dummy(dx_i)` (C3), an output of identifier `0x1e`; the real nullifier is an output
of `0x15`. Equality is a cross-identifier collision (A1). ∎

**Corollary N1 (each note spent at most once).** By A5, the first applied transfer or accepted
exit that carries `nf(cm)` adds it to the nullifier set, and every later one is rejected
(§7.9 rule 3, §13.1.3 X7). Within one transfer, C0 (`nf_1 ≠ nf_2`) forbids the same note at both
spends: two real spends of one `cm` have equal nullifiers by Theorem N. The exit (X2) computes the
nullifier with the same formula from the revealed `nk_d`, `rho` and the recomputed `cm`, so an
exit and a transfer of one note share the nullifier and only one of them succeeds.

C0 is load-bearing here: without it the constraint list alone admits `v_1 = v_2 = val(cm)` for a
single note and C7 then credits twice its value (model finding T-1, SPEC-38). Corollary N1 used
to rest on node rule 3 only. C0 is checked by the verifier on P2 (precheck PC-2, §11.1.1), not
necessarily by the leaf circuit, so the theorem holds for a proof only where its verifier made
PC-2: the node, and a bundle circuit for each leaf proof it verifies (SPEC-67).

## 3. Value conservation

**Theorem V (per transfer).** In every satisfying instance,
`Σ_{i real} val(cmin_i) + vb_in = w_1 + w_2 + fee + vb_out` over the integers, every spent value
is the value of a leaf of the tree at the anchor (or a collision is computable), and every
output value is `val(cm_j)`.

*Proof.* For a dummy spend C3 gives `v_i = 0`. For a real spend C4 defines `cmin_i` and C5 puts
`H_leaf(cmin_i)` at `pos_i` under `anchor_root`; by Lemma T, `cmin_i` is the commitment stored at
`pos_i` in the tree whose root is `anchor_root`, and by Lemma C, `v_i = val(cmin_i)`. C6 opens
`cm_j` with value `w_j`, so `w_j = val(cm_j)` by Lemma C. C2 bounds every term below `2^64`, so
each side of C7 is below `2^66`, and C7 holds as an equation over the integers (a circuit MUST NOT
let it wrap, §11.3); substitution gives the claim. All four notes have asset `ASSET_YEC` (C4, C6),
so the balance is per asset. ∎

**Theorem V′ (pool; restated in specification 0.3.4, SPEC-127).** Let `S_h` be the multiset of
values `val(cm)` of the leaves of the tree after block `h` whose nullifier is not in the
nullifier set, and `X_h` the total value of the exits accepted (nullifier added, claim opened)
but not yet released by block `h`; in frozen mode, until the settlement pays (§13.3.9), `X_h`
also counts the frozen-mode claims that are not notes: voided outputs and queue entries, and
exit claims released in frozen mode. With the turnstile `B_h` of §13.3.2, and assuming no
collision is ever exhibited, at every block from activation until the settlement's first
payment,

```
Σ S_h = B_h − X_h
```

— in words, the value of the unspent notes inside the pool equals what the pool holds less what
it owes to exits already accepted, from the activation block on. Frozen-mode claims never
exceed face value (§13.3.9).

(Specification 0.3.1 to 0.3.3 stated `Σ S_h = B_h + CANARY_VALUE − X_h`: the turnstile did not
hold the funded canary note's value, so whoever spent the note, which takes a forged proof, was
paid its exempt withdrawal from honest value and its output notes claimed honest value too.
Model finding K-2 of `yugen-models` `docs/findings.md`; provenance there: Original, the Ycash
developers, 2026.)

**At specification 0.6.0 (SPEC-231, SPEC-232).** The funded canary note is not funded: `cm*` is
still leaf 0, the activation block deposits nothing (`B = 0`), and no transfer may name `nf*`, so
leaf 0 can never be spent. Read the theorem with `S_h` taken over the leaves other than leaf 0;
there are no exits and no frozen mode, so `X_h = 0`, and the statement is `Σ S_h = B_h` at every
block from activation. The proof below is 0.5.5's; for 0.6.0 its base case is `Σ S = 0 = B` and of
its step only the applied transfer remains (the events that queue, void, release or settle do not
exist), with the turnstile and the supply identity of §13.3.2 as the node rules it rests on. A
forged transfer still breaks Theorem V and with it this statement: the turnstile then bounds what
leaves the pool by `B`, and nothing else does (§13.3.10).

*Proof, by induction over blocks; within a block, over the pool events in order.*

*Base (activation).* Before the activation block the tree is empty, the nullifier set holds no
Yugen nullifier, `B = 0` and `X = 0`. The activation block appends the funded canary note
`cm*` as leaf 0, before any transfer of the block, with `val(cm*) = CANARY_VALUE` (§13.2: `cm*`
commits to `LE64(CANARY_VALUE)`, so by Lemma C its value is `CANARY_VALUE`), and deposits
`CANARY_VALUE` into `B` from the activation parameters' funding (§13.3.2, SPEC-127). Its
nullifier `nf*` is not in the set. So `Σ S = CANARY_VALUE = B − 0`.

*Step.* Each event below keeps `Σ S − B + X` at zero.

1. *An applied transfer* (leaf or bundled, a funded-note spend included). By Theorem V its real
   spends are leaves at the anchor, which is a prefix of the current tree (append-only, §6),
   each not yet nullified (A5) and nullified now (Corollary N1); its outputs are appended with
   values `w_j`. So `Σ S` changes by `w_1 + w_2 − Σ v_i = vb_in − vb_out − fee`, which is
   exactly the change of `B` (§13.3.2: the debit is made once, at application, whether the
   withdrawal is immediate, maturing or queued). The funded-note spend is no exception: its
   `vb_out = BOUNTY_AT_CLAIM` (SPEC-107) is debited from `B` like any withdrawal, and the note's
   `CANARY_VALUE` leaves `S` while its outputs, `CANARY_VALUE − BOUNTY_AT_CLAIM − fee` in all,
   enter it. `X` is unchanged. Where the fee goes once it has left `B` (the coinbase, host
   outputs, the canary reserve, and since 0.4 the reserve for fee income above the window's
   budget `Kf`, SPEC-148) is outside the pool and changes nothing here.
2. *A transfer that is not applied* (skipped, or any canary claim) changes neither the tree nor
   the nullifier set nor `B` (§7.8, §13.2, SPEC-41).
3. *An accepted exit reveal* nullifies one leaf, removing its value `v` from `S` (X2, X5 make
   the revealed note a leaf, by Lemma T and Lemma C), and opens a claim of the same value, so
   `X` rises by `v`; `B` is unchanged. The funded note's exit, if anyone ever reveals one, is
   the same with `v = CANARY_VALUE`.
4. *A released exit claim* in normal mode lowers `X` by its amount and debits `B` by the same
   amount (§13.3.2). A claim released in frozen mode (X8) becomes a frozen-mode claim of the
   same amount and stays in `X`; `B` is unchanged until the settlement pays.
5. *Queue service, maturity and voiding.* Serving a queue entry and the end of a maturity move
   no value into or out of the pool (SPEC-96: the entry was debited at application). Voiding
   at frozen-mode entry credits `B` by the voided amount and opens a frozen-mode claim of the
   same amount (SPEC-97), which `X` counts in frozen mode: both sides rise by it.
6. *Disconnects* replay the undo record, which restores exactly the tree size, the nullifier
   set, `B`, the queue and the claims (§13.3.2, T-2). ∎

The settlement then pays claims from `B` in buckets, at most at face value (§13.3.9); from its
first payment the identity is no longer the invariant, and the guarantees are those of §13.3.9
(no claim above face value, every claim in full when the pool is solvent).

*What it gives the settlement.* At a freeze, `B_f = Σ S + X`: the pool holds every unspent
note's value and every claim's, so the honest claims are paid in full whenever no forged value
was created. If the funded note is the only thing a forger spends, the forger's outputs are
notes backed by the note's own value and the exempt withdrawal came from it; the honest holders
lose nothing (model K-2's `FiringAloneCostsAliceNothing`). A forged transfer breaks Theorem V,
and the difference then shows as `V > B_f`, the measured over-claim of §13.3.9, except for value
nobody claims; the unspent funded note, which nobody can claim, is counted by SPEC-131.

The turnstile then bounds the damage of any failure of A4: `B` never goes below zero, so no
proof forgery can take more than the pool holds, and §13.3.5 bounds how fast.

## 4. Spend authorization

**Theorem A0 (mode 0).** In a satisfying instance with `auth_mode = 0` and a real spend `i`,
let `cmin_i` be a leaf whose opening was created by a wallet with Falcon key `pk` and salt
`salt_d`, that is, `auth = H_auth(rkh_d || H_sig(0x01 || pk || salt_d))`. Then `(r, s2)`
satisfies F2 to F5 for `(h, m)` with `enc(h) = pk`, or a collision is computable.

*Proof.* C4 computes `auth_i = H_auth(rkh_i || H_sig(0x01 || enc(h) || salt_i))` and `cmin_i`
with it. By Theorem V, `cmin_i` is the leaf, so by Lemma C `auth_i = auth`. By A1 on `H_auth`,
`rkh_i = rkh_d` and `H_sig(0x01 || enc(h) || salt_i) = H_sig(0x01 || pk || salt_d)`; by A1 on
`H_sig`, `enc(h) = pk` and `salt_i = salt_d`. C8 bounds every coefficient by 12288 < 2^14, so
each coefficient equals its 14-bit field and `enc` is injective: `h` is exactly the key's
coefficient vector, the canonical representative of the key modulo 12289. (Without C8 a
witness `h[t] + 12289 < 2^14` names the same ring element under a different encoding, so a note
committed to a non-canonical encoding would be spendable by the same key under a second `auth`;
vector `pk-non-canonical-coefficient`.) C9 then gives F2 to F5 for `(h, m, r, s2)`. ∎

**Corollary A0′.** By A3 an adversary without the wallet's signing key cannot produce `(r, s2)`
for a digest the wallet never signed. `m` is P7, which the verifier computes as
`SHAKE256(label || transfer_hash)` from the on-chain bytes and never takes from the prover
(§11.1.2), and the
transfer hash (48 bytes since 0.4, a binding-set digest under A1) covers every on-chain byte of
the transfer and the context (§7.3), the anchor block hash included (0.4, SPEC-135), so a satisfying
instance that spends a wallet's note exists only for a transfer the wallet signed, with exactly
its nullifiers, outputs, fee, value balance, transparent outputs and packages. Both real spends
open to the same `h` (C4 uses one `enc(h)`), so one signature authorizes both (SPEC-9). A
transfer with two dummy spends needs no key: by C3 and C7 it can only add value
(`vb_in = w_1 + w_2 + fee`, with `vb_out = 0` because the verifier sets at most one of P5, P6).

*Fresh statements (0.4, F-1, SPEC-135).* The theorems of this document are about satisfying
instances and hold whatever the statement; freshness is not used. It bears on A4: since the
transfer hash covers the anchor block's hash, every non-canary statement is unknown until its
anchor block is mined, so a generic forgery against A4 must be found inside the anchor window
(`yugen-protocol.md` §7.3, §18.1), while the canary statements stay constants on purpose (§13.2).
The mode a theorem speaks of is the consensus mode of the transfer's scheme (PC-1, SPEC-150):
P8 never comes from a prover.

**Theorem A1 (mode 1).** In a satisfying instance with `auth_mode = 1` and a real spend `i` of a
leaf with recovery hash `rkh_d`: the witness holds `rk_i` with `H_rk(rk_i) = rkh_d` (C10, with
`rkh_i = rkh_d` as in Theorem A0), and the exit tag `t_i = H_exit-tag(nkc_d || rk_i)` is not in
the registry set at the anchor height (C11), or a collision is computable.

*Proof.* As in A0 for `rkh_i = rkh_d` and `nkc_i = nkc_d`. C10 gives the preimage. C11 gives a
range leaf `(lo, hi)` at `rpos` under `reg_root` with `lo < t_i < hi`; by Lemma R it is a leaf of
the registry tree at the anchor height, whose leaves are consecutive elements of the sorted tag
set with sentinels (§13.1.4), so no element of `T` lies strictly between `lo` and `hi`, and
`t_i ∉ T`. ∎

By A2 only a holder of `rk_d` produces such a witness; by §13.1.4 an address's tag is in `T` at
every anchor valid at least `EXIT_REVEAL_MIN` blocks after its first exit commitment, and it
never leaves (SPEC-63), so a former payer who learns `rk_d` from a reveal cannot spend the
address's other notes in mode 1.

## 5. No note without a matching commitment

**Theorem C.** (a) Every leaf of the note tree other than leaf 0 is a commitment `cm_j` of an
applied transfer, and that transfer's satisfying instance opens it by C6 with asset `ASSET_YEC`,
value `w_j` and `rho = H_rho(nf_1 || j)`. (b) Every value that leaves a real spend is the value of
such a leaf (Theorem V). (c) No two leaves share `rho`, so no two leaves share a commitment, and
two notes of equal content cannot be created ("Faerie Gold").

*Proof.* (a) Leaves are appended only from applied outputs (§6, §7.8), and leaf 0 is `cm*`. By A4
the applied transfer has a satisfying instance with its `cm_j` public; C6 is its opening.
(c) An applied transfer's `nf_1` is added to the nullifier set and no later applied transfer can
carry it (A5); exits add only real nullifiers, never equal to an `nf_1` that a later transfer
uses, because that transfer would then be rejected. So `nf_1` values of applied transfers are
pairwise distinct, `j ∈ {1, 2}` separates the two outputs, and by A1 on `H_rho` the `rho` values
are pairwise distinct (at 48 bytes since 0.4: a collision of `H_rho` is a `2^192` search, R-2);
`rho* = H_canary-rho()` is a different identifier's output. Distinct `rho` in the openings gives
distinct commitments by Lemma C. Spending is then unique per leaf by Corollary N1, because the
nullifier depends on `rho` and `cm` only, not on the position. ∎

*Credit once (0.4, SPEC-136).* (c) is "or a collision": with `dx` free, a collision of `H_rho`
between a dummy spend's and a real `nf_1` would give one commitment at two positions with one
nullifier. Wallets and hosts credit a commitment at most once, at its earliest applied position
(`yugen-protocol.md` §7.8), so even such a collision credits no value twice.

**Theorem K (canaries).** (a) No satisfying instance has a real spend against `anchor_root =
root*` without a collision or a preimage of `H_yugen-canary` (A2): C5 would make `root*` an
`H_node` output. (b) A satisfying instance with two dummy spends and `vb_in = 0` has
`0 = w_1 + w_2 + fee + vb_out ≥ fee > 0`, a contradiction, so a canary-root claim (`vb_out ≥ V_c`,
`vb_in = 0`) needs a real spend and hence (a). (c) Spending `cm*` needs `auth_i = auth*`
(Theorem A0's first step), a preimage of `H_canary-auth()` under `H_auth` (A2); a dummy cannot
emit `nf*` (Theorem N). ∎

## 6. Formalisation in Lean

Target: Lean 4 with Mathlib, one file per section above, no `sorry`, checked in CI.

- **Objects (0.4).** `Bytes32 := Fin 32 → UInt8` and `Bytes48 := Fin 48 → UInt8`; the framed hash
  as uninterpreted functions per output length, `H32 : RegistryId → List UInt8 → Bytes32` and
  `H48 : RegistryId → List UInt8 → Bytes48`, with the registry's body lengths and each
  identifier's output length as hypotheses on the call sites (a binding-set identifier is only
  ever called through `H48`). `PublicInputs` and `Witness` as structures with the field types of
  §11.1 and §11.2 (P1, P3, P9, `rho_i`, `onkc_j` and the path siblings `Bytes48`), integers as
  `ℕ` with the C2 bounds as hypotheses.
- **Constraints.** One `Prop` per constraint, `Sat p w := C0 p ∧ C1 p w ∧ … ∧ C11 p w`, written
  to mirror §11.3 line by line (the circuit authors and the reviewer compare the two). `Root` by
  structural recursion over `Fin 20` (T1, four children a level) or `Fin 40` (T1b, two), one
  definition per shape with the shape as a parameter of `Sat`; `RegRoot` over `Fin 40`. Equality
  of 48-byte values is equality of `Bytes48`, all 48 bytes (SPEC-146).
- **Assumptions as data, not axioms.** Collision resistance cannot be an axiom of a fixed
  function. Each theorem is stated as an explicit reduction: `Sat p w → claim ∨ ∃ id x y, x ≠ y
  ∧ H id x = H id y`, with the witness of the disjunction built from `p`, `w` and the chain
  state. This is the "or a collision" form used above and needs no probability.
- **Falcon.** F2 to F5 as a decidable predicate `FalconOK h m r s2` over `ℤ` with the
  negacyclic product defined by its sum formula; A3 enters only Corollary A0′, as a hypothesis
  on the adversary, outside the reduction.
- **Arithmetic.** C7 and the bounds discharge with `omega` and `linarith`; the injectivity of
  `enc` under C8 by `decide` on the 14-bit packing lemma for one coefficient, lifted with
  `Function.Injective` over `Fin 512`.
- **Chain-level theorems** (V′, N1, C(c)) need a model of blocks, applied transfers, the
  nullifier set, the tree and undo records: a small transition system whose state is the
  tuple of §13.3.2 and whose invariants are proved by induction over `List Block`, matching the
  step 0.7 models (`yugen-models`) so the two can be compared rule for rule.
- **Link to the vectors.** A `#eval`-able executable version of `Sat` over concrete bytes,
  run on `vectors/statement.json`, ties the formal constraints to the reference crate and to
  `check_statement.py`: three implementations of one list, each agreeing with the recorded
  verdicts.

Acceptance criteria for the formalisation: every theorem of §2 to §5 proved in the reduction
form, for both tree shapes; `Sat` agrees with every stored statement vector of
`vectors/statement.json` (T1) and `vectors/statement_t1b.json` (T1b), the byte-32 and byte-47
negatives among them; the C0 theorem fails, with a computed counterexample, when C0 is removed
from `Sat`.
