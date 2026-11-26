# Payment requests: security lemmas against the specification

**Not machine-checked.** Pen-and-paper arguments, written against `yugen-protocol.md` version
0.2 (§4.3, §5, §7.5 to §7.8, §9). They replace lemmas L1 to L6 of
`yugen-models/docs/request-and-exit-analysis.md`, which were stated against the plan's
wording (`k_i = PRF(ivk_req, i)`, a tag without the asset, one address per wallet). Each lemma
says what changed and whether it held. A lemma that failed under the specification is a defect;
its fix is decision SPEC-62 and is in the specification text and the vectors.

## Setting

Assumptions as in `statement-theorem.md` §1: A1 (collision resistance of the framing, including
the tree-node calls of §3.3), A2 (preimage resistance); in addition, each keyed identifier is a
pseudorandom function of its key (A6, this document only). Seeds and keys are uniform. The
adversary sees the chain and the mempool, orders blocks and reorganises up to depth 99.

The derivation as specified, for request `(D, c)` of a wallet with request key `ivk_req`:

```
d       = 0x01 || LE32(D) || LE16(c)                    its own address (§4.3)
k       = PRF_req(ivk_req, d)
request = version|single_payer || network || LE32(asset) || LE32(D) || auth_d || nkc_d || k
itag_j  = trunc_6( PRF_tag(k, LE32(asset)) )
iamt_j  = LE64(v) XOR trunc_8( PRF_val(k, LE32(asset) || nf_1 || j) )
rho_j   = H_rho(nf_1 || j)
rcm     = PRF_rcm-req(k, LE32(asset) || nf_1 || j)
cm_j    = H_cm(LE32(asset) || LE64(v) || auth_d || nkc_d || rho_j || rcm)
```

The day `D` is the issuing wallet's anchor day (§9.1, SPEC-62). A sender refuses a request
whose day is not within `REQ_LIFETIME_DAYS` of its anchor day (§9.2). `single_payer` is a
wallet rule, not consensus.

Fact U (uniqueness of `(nf_1, j)` among applied outputs). The nullifier set holds every
nullifier of an applied transfer, and a transfer with a nullifier already in the set is not
applied (A5); C0 makes the two nullifiers of one transfer distinct. So `nf_1` differs between
any two applied transfers, and `(nf_1, j)` differs between any two applied outputs.
**Fact U does not hold for transfers that are not applied:** a skipped transfer in a bundle
(§7.8) and a mempool transfer that conflicts with an applied one carry the same `nf_1` as the
applied one.

## L1. Amount secrecy

**As stated (plan).** An adversary without `k_i` learns nothing about `v` from `amt`; holds also
when one request is paid twice, because the two payments' `nf_1` differ.

**Under the specification: failed in one case, fixed.** The pad `PRF_val(k, asset || nf_1 || j)`
is used once per applied output (Fact U), so for applied outputs `iamt_j` is a one-time pad
under A6. But a wallet that broadcasts a transfer and then a second one spending the same
first note (a fee bump, a retry, a replacement) produces the same `nf_1`; if output `j` of both
pays the same request with amounts `v` and `v'`, both amount fields are public (mempool, or
the skipped copy in a bundle) and `iamt XOR iamt' = LE64(v XOR v')`. The same holds when spend
1 is a dummy re-derived with the same anchor height and counter (§5.6).

**Fix (SPEC-62, wallet rule in §9.2).** A wallet that builds another transfer with the same
`nf_1` gives each request output at index `j` the same amount, or does not pay that request
at that `j`. Vector: `request.json`, field `conflicting_payment`, shows the leak the rule
prevents; `check_vectors.py` checks the identity.

**Corrected lemma L1.** Let the sender follow the SPEC-62 rule. An adversary that does not hold
the request (does not know `k`) learns nothing about the amount of any payment to it from the
amount fields beyond a negligible advantage under A6, including when the request is paid more
than once. Holders of `k` (the payer, and anyone the request was passed to) read every amount;
holders of the payer's outgoing key read it from the outgoing record (§7.5).

*Argument.* The pad's input `(asset, nf_1, j)` takes a distinct value for every applied output
(Fact U). Two non-applied transfers sharing `nf_1` either have the same request amount at `j`
(the rule), and then identical `iamt_j`, or pay another recipient at `j`, whose field is a
filler or a pad under another key. The 64-bit pad is the truncation of a PRF output. ∎

## L2. Unlinkability across requests

**As stated (plan).** For `i ≠ i'` the tags and amount fields are independent to an observer
without `ivk_req`; two requests from one address share `auth_d` and `nkc_d` (R-6); 48-bit tags
collide after about 2^24 requests.

**Under the specification: holds, with the R-6 limit removed.** Every request has its own
address `d = (request, D, c)` (SPEC-12), so `auth_d`, `nkc_d` and `k` are three independent PRF
outputs per request (`nk_d`, `rk_d`, `salt_d` are keyed by `d` under different masters).

**Corrected lemma L2.** (a) On chain: for requests `(D, c) ≠ (D', c')` of one wallet, the
incoming tags, amount fields and output commitments of their payments are jointly
indistinguishable from those of two requests of two different wallets, to anyone who holds
neither request. (b) Off chain: whoever holds both requests learns from them only their
networks, assets and issue days; nothing in two requests of one wallet is equal or related by
a computable function except those three fields.

*Argument.* (a) Each on-chain value is a PRF output under `k` or a hash with `rcm` (PRF output
under `k`) as input; the `k` of different addresses are PRF outputs on distinct `d` (A6).
(b) `auth_d = H_auth(H_rk(rk_d) || H_sig(0x01 || pk || salt_d))` hides `pk` behind a
per-address salt (§5.1); `nkc_d` is a hash of a per-address PRF output. ∎

*Limits that remain.* All payments to one request share its tag, and the tag is public: a
request paid twice is visibly paid twice (the reason `single_payer` is set by default). Equal
issue days are a weak hint to a holder of both requests. A tag collision (48 bits; about
2^24 requests on chain before a collision is likely) is a lookup hint only: a recipient credits
after recomputing `cm` (L4), so a collision costs one commitment check and never a false
credit.

## L3. Commitment hiding to outsiders

**As stated (plan).** `cm` is independent of `(v, auth, nkc)` in the random-oracle model because
`rcm` is pseudorandom to anyone without `k_i`.

**Under the specification: holds; "outsiders" made precise.** `rcm = PRF_rcm-req(k, asset ||
nf_1 || j)` and `cm` includes `asset`.

**Corrected lemma L3.** To anyone who knows neither `k` nor the opening, a payment's `cm_j` is
indistinguishable from a uniform value, whatever `(asset, v, auth_d, nkc_d)` it commits to.
Holders of `k` know the request's `auth_d`, `nkc_d`, `asset` and `k`, read `v` from the amount
field, and can recompute `cm_j`: the commitment hides nothing from them, by design (§9.1: whoever
holds a request sees every payment to it).

*Argument.* Under A6 `rcm` is uniform to anyone without `k`; `H_cm` with a uniform 32-byte input
is modelled as a random oracle (as in the plan's lemma), so its output is independent of the
other inputs. ∎

## L4. Sound credit

**As stated (plan).** If the recipient recomputes `cm` from its own values and finds it in the
tree, a note with exactly those values exists; only the holder of `nk_d` and the Falcon key (or
`rk_d` in the recovery era) can spend it; the payer knows the opening but neither key; R-3 is
handled by SPEC-29, E-3 and X-1, and the recovery branch by SPEC-28.

**Under the specification: holds; two dependencies corrected.** The recipient's values are the
request's `asset`, `v` from the amount field, `auth_d` and `nkc_d` of address `d`, `rho_j` from
`nf_1` and `j`, and `rcm` from `k`; it credits only an applied output with a membership path
(§7.8).

**Corrected lemma L4.** If a recipient credits a payment to request `(D, c)`, then (a) an applied
output with exactly the opening `(asset, v, auth_d, nkc_d, rho_j, rcm)` is in the note tree,
unless a collision of `H_cm` (A1) is computable; (b) a satisfying spend of it in mode 0 needs a
Falcon signature under the key bound to `auth_d` (Theorem A0) and the nullifier key `nk_d`,
neither of which the request or the payer has; (c) after a hash-only exit of any note of
address `d` makes `nk_d` and `rk_d` public, nobody but the holder of the address can exit
another note of `d` to a different payout (X6 with SPEC-55 to SPEC-58), and in the recovery era
nobody can spend another note of `d` through the recovery key (C11 with SPEC-28, provided the
holder follows the SPEC-60 reveal rules); (d) a payment in another asset never satisfies the
recipient's check, because `asset` is an input of the tag, `rcm`, the pad and `cm`.

*Argument.* (a) Lemma C and the recipient's own recomputation; the membership path binds the
leaf (Lemma T). (b) `nk_d` is `PRF_nk-d(nk, d)`, never in a request; `auth_d` opens only to
`rkh_d` and `sig_d` of the address (A1, A2). (c) As argued in §13.1.3 and §13.1.4; the
SPEC-60 dependency is new: the tag becomes permanent only with an accepted reveal, while
`rk_d` is public from the reveal's broadcast. (d) Different `LE32(asset)` inputs give
independent PRF outputs; statement version 0 fixes `ASSET_YEC` on every output in any case. ∎

*Remark.* Per-request addresses also shrink R-3's exposure: a single-payer request address
normally holds one note, so after its exit no other note of the address exists to steal.

## L5. Restore completeness

**As stated (plan).** From the seed alone the wallet re-derives `k_i` up to the gap limit, looks
the tags up, reads `v`, rebuilds `rcm`, `rho` and confirms `cm`; complete for payments whose
request index lies within the gap limit.

**Under the specification: failed in two cases, fixed.** The index is `(D, c)`; restore scans,
for each day, counters up to a recorded high-water mark or `REQ_SCAN_PER_DAY` and then
`REQ_GAP` misses (§9.3).

1. *Late payments.* Version 0 restored only transfers anchored in days `D` to
   `D + REQ_LIFETIME_DAYS − 1`, but said nothing of the live wallet. A payer that ignores the
   refusal window (§9.2 is a sender rule; consensus cannot see a request) pays a request after
   its seventh day; a live wallet that watches the tag credits it, and a restore from seed
   loses it.
2. *Issue day ahead of the payer's anchor.* With `D = floor(height / DAY_BLOCKS)` at issue, a
   request issued in the first `ANCHOR_MIN_DEPTH` blocks of a day was refused (`a < D`) by a
   payer at the same tip, whose anchor is still in the previous day (vector `request.json`,
   field `issue`, `tip_day_payable` false for tips 0 to 2 blocks into a day). Payable requests
   are what restore scans for; an unpayable one is a lost payment, and a payer that overrides
   the refusal pays a transfer anchored before `D`.

**Fix (SPEC-62).** The issue day is the issuer's anchor day (§9.1), so a payer whose tip is not
behind the issuer's always has `a ≥ D`. Restore and the live wallet credit a payment found in
any applied transfer anchored at or after `(D − 1) × DAY_BLOCKS`, with no upper bound (§9.3);
`PaymentRequest::credits` in the reference, tested in `request_restore_from_seed`.

**Corrected lemma L5.** A wallet restored from its seed alone credits exactly the payments to
its requests that the live wallet credited, provided every such request `(D, c)` has
`c ≤` the recorded high-water mark for `D`, or, without one, `c` below `REQ_SCAN_PER_DAY` or
within `REQ_GAP` of the last paid counter of that day. It needs no mailbox, no package and no
wallet state beyond the high-water marks.

*Argument.* The wallet re-derives `ivk_req`, then `k`, `auth_d`, `nkc_d` for each `(D, c)` in
range, and the tag. For each applied transfer anchored at or after `(D − 1) × DAY_BLOCKS`
whose `itag_j` matches, it reads `nf_1` and `j` from the transfer, computes the pad and `v`,
`rho_j`, `rcm`, and accepts if `cm` matches (L4). The live wallet credits under the same
condition, so the two sets are equal. ∎

*Limit that remains.* Without a recorded high-water mark, a day with more than
`REQ_SCAN_PER_DAY` requests followed by `REQ_GAP` unpaid ones is scanned only to the gap; this
is the bound the specification states (§9.3), not a defect. Later statement versions with more
than one asset scan each supported asset's tag.

## L6. The outgoing viewing key cannot test a payment

**As stated (plan).** `rcm` is keyed by `k_i`, not by `ovk_view`, so the outgoing-key holder
cannot recompute `cm` of a payment to a published request.

**Under the specification: holds; scope made precise.** The outgoing key holds `ovk_view` only
(§4.5).

**Corrected lemma L6.** A holder of the sender's outgoing viewing key alone reads `v` and the
internal-address index from each outgoing record (§7.5), but cannot confirm either against
`cm_j` for any output: for a request payment `rcm` needs `k`, derived from the recipient's
`ivk_req`; for a static or change output `rcm` needs the sender's `rsk` (§5.5); and neither the
pad nor the tag of a request payment is computable without `k`. Unless the holder also holds
the request (then L3's "holders of `k`" case applies), `cm_j` stays indistinguishable from
uniform to it.

*Argument.* `ovk_view` keys only `otag` and `pad`; `rsk`, `ivk_req` and every `k` are PRF
outputs under other keys or other masters (§4.2, A6). ∎

## Summary

| Lemma | Plan wording | Under the specification | Change |
|---|---|---|---|
| L1 | holds | failed for conflicting transfers sharing `nf_1` | SPEC-62 wallet rule (§9.2) |
| L2 | holds with the R-6 limit | holds; R-6 limit gone (per-request addresses) | none |
| L3 | holds | holds; holders of `k` see the opening | none |
| L4 | holds | holds; depends on SPEC-55 to SPEC-58 and the SPEC-60 reveal rules | none beyond SPEC-60 |
| L5 | holds within the gap limit | failed for late payments and for requests issued at a day's start | SPEC-62: issue day = anchor day (§9.1); credit window without upper bound (§9.3) |
| L6 | holds | holds | none |
