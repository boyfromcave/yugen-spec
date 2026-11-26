# Payment requests and the hash-only exit: security lemmas

**Not machine-checked.** These are pen-and-paper arguments. Where a lemma is also covered by a bounded model in `models/` or `tla/`, the model is named.

**Assumptions:**
- `PRF` is a pseudorandom function;
- `H` (Keccak/SHAKE256, domain-separated) is collision-resistant and behaves as a random oracle;
- seeds and keys are uniformly random;
- the adversary sees the whole chain and mempool, orders blocks, and may reorg up to D = 99.

The request derivation follows plan §6: `k_i = PRF(ivk_req, i)`, `rcm = PRF(k_i, nf_1 || j)`, `tag = trunc_6(PRF(k_i, "tag"))`, `amt = v ⊕ PRF(k_i, "val" || nf_1 || j)`. The exit follows spec §13.1.

## Payment requests

**L1 (amount secrecy).** An adversary without `k_i` learns nothing about `v` from `amt`, beyond a negligible advantage.
- Argument: `(nf_1, j)` is unique per output. `nf_1` is unique by the nullifier set and T-1, and `j` separates the two outputs, so each pad `PRF(k_i, "val"||nf_1||j)` is used once.
- Under PRF security the pads are indistinguishable from fresh uniform 64-bit strings, so `amt` is a one-time pad.
- This holds also when one request is paid twice, because the two payments' `nf_1` differ.

**L2 (unlinkability across requests).** For `i ≠ i'`, the tags and amount fields of payments to `i` and to `i'` are independent of each other to an observer without `ivk_req`.
- Argument: `k_i` and `k_i'` are distinct PRF outputs under `ivk_req`, so they are pseudo-independent keys.
- Limits:
  - two payments to the same request share `tag` (stated in the plan);
  - two requests from one address share `auth_d` and `nkc_d` in the request data, so anyone holding both requests links them (review R-6; fix: per-request addresses);
  - with 48-bit tags, unrelated requests collide after about 2^24 requests. A colliding tag is only a lookup hint: the wallet credits a payment only after recomputing `cm` (L4), so a collision costs a wasted check, never a false credit.

**L3 (commitment hiding to outsiders).** `cm = H_cm(asset || v || auth || nkc || rho || rcm)`, where `rcm` is pseudorandom to anyone without `k_i`. In the random-oracle model `cm` is then independent of `(v, auth, nkc)`.

**L4 (sound credit).** If the recipient recomputes `cm` from its own `(v, rcm, auth_d, nkc_d, rho)` and finds it in the tree, then a note with exactly those values exists, by the collision resistance of `H_cm`.
- Only the holder of `nk_d` and of the Falcon key (or `rk_d`, in the recovery era) can spend it.
- The payer knows the full opening but has neither key.
- After an exit at `d` reveals `nk_d` and `rk_d`, the payer could compute the note's nullifier; that is review R-3. SPEC-29's registry and the fixes E-3 and X-1 keep the payer from exiting the note to itself, and SPEC-28's tag keeps it from spending through the recovery branch. Model-checked in bounded form: `exit/normal fixed`, `exit/spec fixed`.

**L5 (restore completeness).** From the seed alone the wallet re-derives `k_i` for `i` up to the gap limit, then each `tag`, and looks the tags up on chain. For each match it reads `nf_1` and `j` from the transfer, computes the pad and `v`, then `rcm` and `rho = H("rho"||nf_1||j)`, and confirms `cm`.
- No mailbox is needed. The lemma is complete for payments whose request index lies within the gap limit (review R-21 bounds this).

**L6 (outgoing key cannot test).** `rcm` is keyed by `k_i`, not by `ovk_view`. A holder of the outgoing key therefore cannot recompute the `cm` of a payment to a published request, and so cannot test it.

## The hash-only exit (specification rules X2 to X8)

**X-L1 (commit hiding).** `xc = H_exit(nf || payout || rk_d)` and `t = H_exit-tag(nkc_d || rk_d)` are random-oracle outputs on a 256-bit secret `rk_d`, so a commit reveals nothing about the note, the payout or the address.
- Limit: all commits of one address carry the same `t`, so an observer learns that they belong to one address, and, if the wallet commits every note, how many notes it has. This is accepted, because SPEC-28's guard needs one tag per address.

**X-L2 (binding).** A reveal is accepted only against a commit with matching `xc` and tag (X2). By collision resistance, the payout script and the note are fixed at commit time.

**X-L3 (earliest commitment, needs R > D).** Nobody but the owner can compute `t` or `xc` before the owner's first reveal, because both need `rk_d`. That reveal is in a block at least R after the owner's commit. When `R > D`, the owner's commit is below any reachable reorg by the time a third party learns `rk_d`, so every third-party commit has a later position.
- With `R = 16 < 99` this fails: finding E-3 on SPEC-30 shows the counterexample.

**X-L4 (one payout per address).** The registry entry for `nkc` changes only to a commit position strictly earlier than the current one (X6), so its final value is the payout of the earliest valid commit whose reveal lands within its window.
- With X-L3, that is the owner's, provided the owner's reveal is not censored beyond its window (up to 80,640 blocks with a refresh; X-3 is needed to protect the refresh).
- Model-checked in bounded form: `exit/spec as written, R > D`, and the fixed configuration with censorship.

**X-L5 (no double payout).** `nf` enters the nullifier set at the first accepted reveal. Each `nf` has at most one current claim (a new one voids the one it supersedes), and a released claim blocks every further reveal and every proof spend (X7). Each note is therefore paid at most once. Model-checked: `NoNotePaidTwice` in every exit/spec configuration, in both checkers.

**X-L6 (termination: no replace-and-void livelock).**
- Each registry replacement strictly lowers the registry position.
- Each claim replacement for one `nf` strictly lowers that claim's position.
- Positions are finite and the set of pending commits only shrinks as reveals and expiries happen.
- So only finitely many replacements can happen, and every chain of voids and re-reveals ends in a released claim or in expiry.
- Model-checked in bounded form: the AG EF goal "both honest notes can still be paid", in Python only.

**X-L7 (no lock-out by third parties; holds with the fixes X-1 to X-3).**
- With pending commits keyed by `(xc, t)`, a commit without `rk_d` cannot occupy the owner's key.
- With the per-tag hold, it cannot hold the owner's claims.
- With the late-refresh window, it cannot shorten the owner's window by more than the lead.
- So a party without `rk_d` can only delay an exit by censorship.
- Without the fixes, X-1 to X-3 give counterexamples, and those counterexamples are model-checked.

## Spec 0.3 revisions (model-checked where named)

**X-L7 revised (no lock-out by third parties).** The lemma's step "with the per-tag hold, a party without `rk_d` cannot hold the owner's claims" is true only until the address's first accepted reveal. That reveal publishes `rk_d` and `nk_d`, so `t = H_exit-tag(nkc_d || rk_d)` becomes public and anyone can commit under it. A junk commit under the public tag, mined before the owner's commit of a later note, holds that note's claim until it expires (up to `2 × EXIT_REVEAL_MAX` with its refresh) and can be renewed; in frozen mode it outlasts the late window and the note is never paid (finding X-4, `exithold/spec`). With the fix (a claim is held only by same-tag commits earlier than both its own commit and the address's registry position `e`), the lemma holds again: every commit earlier than `e` was made before the first reveal, when only the owner could compute the tag (X-L3), and a reveal that changes the payout needs a commit earlier than `e` (X6), so the hold loses no protection. Model-checked: `exithold/fixed`, and every earlier adversary in `exit/spec fixed with the registry-limited hold`.

**X-L4 and the recovery branch across a mode switch.** A former payer who knows a later note's opening, with `rk_d` and `nk_d` public, cannot take the note through mode 1: the tag entered the registry at the address's first commit, at least `EXIT_REVEAL_MIN ≥ ANCHOR_WINDOW + 16` blocks before `rk_d` could be public, so every anchor valid afterwards has a registry root containing the tag and C11 fails, whatever height the mode switches at. Nor can he exit it (X6). Model-checked: `FormerPayerCannotTakeN2` in `exithold/*`; with the reveal minimum below the anchor window the model finds the theft.

**The bounty incentive (R-15).** Not a lemma that holds as written; see finding I-1 in `findings.md` for the relation `O ≥ Q(N)` and the settlement-netted fix.
