"""Vectors, since specification 0.6.0 (free movement): `vectors/safety.json` kind `pool-cap` (the
pool cap schedule, the turnstile and the block's running debit, §13.3.2 and §13.3.6), recomputed
here from the specification text, not from `yugen-ref`; `bundle_rules.json` kinds `weight` and
`leaf-size` from §16.2; and the `anchor.json` kinds below. Specification 0.6.0 removed every other
kind this module checked (the 0.3.4 to 0.4.3 kinds listed in the next paragraph), with the rules
they fixed; the functions that recompute them are kept below as the record of those checks and are
no longer reached. `tla/Vectors.tla` and `tla/VectorsData.tla` hold the same removed kinds and are
not regenerated; no TLC encoding of `pool-cap` exists yet.

To specification 0.5.5: yugen-spec `vectors/safety.json`, the kinds the 0.3.4 release added or changed
(incentive-region, canary-value-masking, over-claim, bounty-netting-trace, funded-note-firing,
extraction-trace, extraction-bound, settlement, bounty-shares) and those 0.4 added or changed
(fee-outflow, fee-outflow-window, fee-outflow-trace; extraction-bound and extraction-trace with
SPEC-148's fee term), recomputed here from the specification text (§13.3.1 to §13.3.9), not
from `yugen-ref`. `bundle_rules.json` kinds `weight` and `leaf-size` (changed in 0.4 by
SPEC-140) are recomputed from §16.2 (W1 to W5) in `check_weight`. Every field a vector states is
compared; a difference is reported with the field. The second checker is TLC on
`tla/Vectors.tla` (exact arithmetic on base-10^4 limbs, since TLC integers stop at 2^31).

For the kinds that state a verdict about strategies (incentive-region, canary-value-masking),
the vector is also run through the Horizon model (models/horizon.py) and the model's verdict is
compared with the vector's.

usage: python vectors.py [path to safety.json]
"""

import json
import os

SPEC = os.environ.get("YUGEN_SPEC", os.path.join(os.path.dirname(__file__), "..", ".."))

C0 = 2_100_000_000_000
P = 103_680
CMAX = 64 * C0
WIN = 1152
KP, IP = 125, 250
TAU = 10_000_000_000
MAT = 1152
VC = 100_000_000_000          # CANARY_VALUE
BAC = 100_000_000             # BOUNTY_AT_CLAIM
BMIN = C0 // 20               # BOUNTY_MIN
SF = 100                      # BOUNTY_FREEZE_PERMILLE

KINDS = ("pool-cap",)         # since 0.6.0
MAX_MONEY = 2_100_000_000_000_000
# The kinds of 0.5.5, removed from safety.json at 0.6.0 (kept as the record of what `check` covered).
KINDS_0_5_5 = ("incentive-region", "canary-value-masking", "over-claim", "bounty-netting-trace",
         "funded-note-firing", "extraction-trace", "extraction-bound", "settlement", "bounty-shares",
         "fee-outflow", "fee-outflow-window", "fee-outflow-trace",
         "fee-budget", "fee-budget-trace", "pause-canary-trace",
         # 0.4.2 (SPEC-163, SPEC-164, SPEC-167, SPEC-169)
         "fee-fill", "fee-excess-trace", "canary-release-trace", "system-canaries", "canary-reserve-rearm",
         "maturity-trigger")
ANCHOR_KINDS = ("forgery-window", "forgery-window-trace", "wallet-dropped", "wallet-remake",
                "wallet-remake-transfers")
EXCESS_PERMILLE = 500         # OUTFLOW_FEE_EXCESS_PERMILLE (0.4.2, provisional, SPEC-167)
FEE_PERMILLE = 250            # OUTFLOW_FEE_PERMILLE (0.4.1, provisional, SPEC-158; 0.4: 1000)
BASE_FEE = 100_000
RESERVE_PERMILLE = 20         # CANARY_RESERVE_PERMILLE

# §16.2 at 0.4 (SPEC-140; leaf limits restated at 0.5.2, SPEC-214), 0.3.4 (SPEC-132) and 0.3.3
PROOF_BYTES_MAX, BLOCK_BYTES_MAX, W_MAX = 1_835_008, 2_000_000, 4_000_000
LEAF_LIMITS = {
    "0.4": dict(reserve=1_556_000, bytes=18_480, a=719_116, b=817_736),
    "0.3.4": dict(reserve=1_353_000, bytes=17_456, a=692_504, b=642_560),
    "0.3.3": dict(reserve=1_150_000, bytes=17_456, a=None, b=None),
}
LEAF_KINDS = {"Leaf": ("a", "b"), "ClaimA": ("a",), "ClaimB": ("b",), "Claim": ("a", "b")}
W5_KINDS = ("Bundle", "RecursionClaim")


# ---- §13.3.6, §13.3.5 ------------------------------------------------------------------
def cap(h, h_act=0, h_f=None):
    hp = h if h_f is None else min(h, h_f)
    if hp <= h_act:
        return C0
    q, r = divmod(hp - h_act, P)
    X = C0 * 2 ** q
    if X >= CMAX:
        return CMAX
    return min(CMAX, X + X * r // P)


def KKs(w, h_act=0):
    K = cap(h_act + w * WIN, h_act) * KP // 1000
    return K, K * IP // 1000


def wins(x, y, h_act=0):
    """W(x, y): the windows [x, y) touches; empty if y <= x."""
    if y <= x:
        return []
    return list(range((x - h_act) // WIN, (y - 1 - h_act) // WIN + 1))


def e_last(E, h_act=0, M=MAT):
    """E'': the last creation height whose maturity ends at or before E (none: None)."""
    c = E - M
    return c if c >= h_act else None


def bound_034(a, E, phi=0, fund=False, h_act=0, M=MAT):
    Ell = e_last(E, h_act, M)
    Em = min(E + 1, Ell + 1) if Ell is not None else a
    b = sum(KKs(w, h_act)[1] for w in wins(a, E + 1, h_act))
    b += sum(KKs(w, h_act)[0] - KKs(w, h_act)[1] for w in wins(a, Em, h_act))
    b += phi * max(0, Em - a) + (BAC if fund else 0)
    return b, Em, Ell


def fee_term(a, E, h_act=0, M=MAT, permille=FEE_PERMILLE):
    """SPEC-148: sum over W(a, E_m) of Kf(w) = floor(K(w) * OUTFLOW_FEE_PERMILLE / 1000)."""
    Ell = e_last(E, h_act, M)
    Em = min(E + 1, Ell + 1) if Ell is not None else a
    return sum(KKs(w, h_act)[0] * permille // 1000 for w in wins(a, Em, h_act))


def bound_04(a, E, fund=False, h_act=0, M=MAT):
    """0.4 (SPEC-148): the 0.3.4 bound with phi's term replaced by the sum of Kf."""
    b, Em, Ell = bound_034(a, E, 0, fund, h_act, M)
    return b + fee_term(a, E, h_act, M), Em, Ell


def bound_033(a, E, phi=0, h_act=0, M=MAT):
    """0.3.1 to 0.3.3: windows of [a, E), E_m = min(E, E'), E' the last creation height whose
    maturity ends before E; no exempt withdrawal."""
    Ep = E - M - 1
    Em = min(E, Ep) if Ep >= h_act else a
    b = sum(KKs(w, h_act)[1] for w in wins(a, E, h_act))
    b += sum(KKs(w, h_act)[0] - KKs(w, h_act)[1] for w in wins(a, Em, h_act))
    return b + phi * max(0, Em - a)


def bound_single_k(a, E, phi=0, fund=False, h_act=0, M=MAT):
    """The 0.3 form: one K and Ks, those of the break window, over 0.3.4's window counts."""
    K, Ks = KKs((a - h_act) // WIN, h_act)
    Ell = e_last(E, h_act, M)
    Em = min(E + 1, Ell + 1) if Ell is not None else a
    b = Ks * len(wins(a, E + 1, h_act)) + (K - Ks) * len(wins(a, Em, h_act))
    return b + phi * max(0, Em - a) + (BAC if fund else 0)


def classify(a, G, I, K, Ks):
    if a > K:
        return "Invalid"
    if G + a > K:
        return "Queued"
    if a <= TAU and I + a <= Ks:
        return "Immediate"
    return "Maturing"


# ---- §13.3.4, §13.3.9 ------------------------------------------------------------------
def entitlement(B, share=SF, bmin=BMIN):
    return max(bmin, B * share // 1000)


def over_claim(V, Bf, unspent, spec131=True):
    return max(0, V + (VC if (unspent and spec131) else 0) - Bf)


def deferred(Bc, A, O, lam, rule="0.3.4"):
    if rule == "0.3.4":
        return max(0, min(Bc, A) - lam * O)
    return min(max(0, Bc - lam * O), A)


def settle(balance, cutoff, claims):
    """Rounds (late flag), then buckets min(created, cutoff) ascending; returns (paid, R): R is
    §13.3.9's remaining balance, 0 once a bucket is paid pro rata (its floors stay in the pool
    but are not R)."""
    R = balance
    paid = [0] * len(claims)
    for rnd in (False, True):
        idx = [i for i, c in enumerate(claims) if c[2] == rnd]
        for b in sorted({min(claims[i][1], cutoff) for i in idx}):
            grp = [i for i in idx if min(claims[i][1], cutoff) == b]
            V = sum(claims[i][0] for i in grp)
            if V <= R:
                for i in grp:
                    paid[i] = claims[i][0]
                R -= V
            else:
                for i in grp:
                    paid[i] = claims[i][0] * R // V
                R = 0
    return paid, R


def shares(claims, O, lam, available):
    amt = max(0, min(sum(claims), available) - lam * O)
    out = []
    for c in claims:
        p = min(c, amt)
        out.append(p)
        amt -= p
    return out


# ---- per kind ---------------------------------------------------------------------------
def n(x):
    return None if x is None else int(x)


def pool_cap(v):
    """§13.3.6 and §13.3.2 since 0.6.0, from the text. A schedule is well formed iff it is not
    empty, its first height is 0, heights rise strictly, caps never fall and every cap is in
    [0, MAX_MONEY]; cap(h) is the cap of the last entry at or below h. In a block: a transfer's
    debit d = vb_out - vb_in + fee; a bundled deposit with B - d > cap(h) is skipped (S3, before
    the turnstile); else B - d in [0, MAX_MONEY] and the running debit D + d in
    [-MAX_MONEY, MAX_MONEY] or the block is invalid (bad-yugen-turnstile); a leaf deposit that
    leaves B above cap(h) makes it invalid (bad-yugen-value-cap); a withdrawal is never refused
    or skipped by the cap."""
    sched = [(h, int(c)) for h, c in v["schedule"]]
    wf = bool(sched) and sched[0][0] == 0 and all(a[0] < b[0] and a[1] <= b[1] for a, b in zip(sched, sched[1:])) \
        and all(0 <= c <= MAX_MONEY for _, c in sched)
    cap = lambda h: [c for hh, c in sched if hh <= h][-1]
    if v["case"] == "schedule":
        got = {"well_formed": wf}
        if wf:
            got["lookups"] = [[h, str(cap(h))] for h, _ in v["lookups"]]
        return got
    c = cap(v["h"])
    B0 = B = int(v["balance_before"])
    D = fees = skipped = 0
    steps, result = [], "valid"
    for t in v["transfers"]:
        vb = int(t["vb_out"]) - int(t["vb_in"])
        fee = int(t["fee"])
        d = vb + fee
        after = B - d
        if vb < 0 and not t["leaf"] and after > c:
            skipped += fee
            steps.append(dict(debit=str(d), result="skipped", balance=str(B), running_debit=str(D)))
            continue
        if not 0 <= after <= MAX_MONEY or not -MAX_MONEY <= D + d <= MAX_MONEY:
            result = "bad-yugen-turnstile"
        elif vb < 0 and t["leaf"] and after > c:
            result = "bad-yugen-value-cap"
        if result != "valid":
            steps.append(dict(debit=str(d), result=result, balance=str(B), running_debit=str(D)))
            B, D, fees, skipped = B0, 0, 0, 0
            break
        B, D, fees = after, D + d, fees + fee
        steps.append(dict(debit=str(d), result="applied", balance=str(B), running_debit=str(D)))
    return {"cap": str(c), "steps": steps, "result": result, "balance_after": str(B), "running_debit": str(D),
            "fees": str(fees), "skipped_fees": str(skipped)}


def pool_cap_invariants(vs):
    """Over the `block` vectors: the balance falls by exactly the running debit; a valid block
    never ends above a cap it started under; no withdrawal step is ever skipped or refused by
    the cap; the turnstile's verdict and rule DR's coincide at every step (DR adds no refusal)."""
    bad = []
    for v in vs:
        if v["case"] != "block":
            continue
        cap, B = int(v["cap"]), int(v["balance_before"])
        D = 0
        for t, st in zip(v["transfers"], v["steps"]):
            d = int(st["debit"])
            if int(t["vb_in"]) <= int(t["vb_out"]) and st["result"] in ("skipped", "bad-yugen-value-cap"):
                bad.append((v["name"], "a withdrawal met the cap"))
            if st["result"] == "skipped":
                continue
            turn, dr = 0 <= B - d <= MAX_MONEY, -MAX_MONEY <= D + d <= MAX_MONEY
            if dr and not turn and st["result"] != "bad-yugen-turnstile":
                bad.append((v["name"], "turnstile"))
            if turn and not dr:
                bad.append((v["name"], "rule DR refused what the turnstile accepts"))
            if st["result"] == "applied":
                B, D = B - d, D + d
        if v["result"] == "valid":
            if int(v["balance_before"]) - int(v["running_debit"]) != int(v["balance_after"]):
                bad.append((v["name"], "B_0 - D"))
            if int(v["balance_before"]) <= cap < int(v["balance_after"]):
                bad.append((v["name"], "passed the cap"))
    return bad


def check(v):
    """Returns {field: (vector's value, ours)} for every field that differs."""
    k = v["kind"]
    got = {}
    if k == "pool-cap":
        got = pool_cap(v)
        return {f: (v.get(f), x) for f, x in got.items() if v.get(f) != x}
    if k == "incentive-region":
        c, B = n(v["cap"]), n(v["pool"])
        K = c * v["outflow_cap_permille"] // 1000
        Ks = K * v["outflow_immediate_permille"] // 1000
        N, m = v["windows"], v["maturity_windows"]
        Q = min(B, N * Ks + max(0, N - m) * (K - Ks))
        E = entitlement(B, v["bounty_freeze_permille"], n(v["bounty_min"]))
        nn = min(n(v["at_claim"]), E)
        A, L, lam = n(v["sources"]), n(v["unclaimed"]), v["lambda"]
        D = min(E - nn, A + L)
        r1, r2, r3 = Q <= D, (L == 0 or E - nn >= A + L), lam >= 1
        got = dict(q=Q, entitlement=E, d=D, r1=r1, r2=r2, r3=r3, firing_at_once_dominates=r1 and r2 and r3)
    elif k == "canary-value-masking":
        Hn, T, A = n(v["honest_value"]), n(v["stolen"]), n(v["sources"])
        B0 = Hn + VC
        Bf = B0 - T
        E0, E1 = entitlement(B0), entitlement(B0 - T)
        P0 = BAC + min(E0 - BAC, A)
        R = Bf - min(Hn, Bf)
        O1, O0 = over_claim(Hn, Bf, True), over_claim(Hn, Bf, True, False)
        p1 = T + BAC + deferred(E1 - BAC, A + R, O1, 2)
        p0 = T + BAC + deferred(E1 - BAC, A + R, O0, 2)
        got = dict(balance_at_freeze=Bf, fire_at_once=P0, over_claim=O1, over_claim_without_the_note=O0,
                   remainder=R, payoff=p1, payoff_without_the_note=p0,
                   steal_then_fire_beats_firing_at_once=p1 > P0,
                   steal_then_fire_beats_firing_at_once_without_the_note=p0 > P0)
    elif k == "over-claim":
        V, Bf, u = n(v["total_face"]), n(v["balance_at_freeze"]), v["funded_note_unspent"]
        got = dict(over_claim=over_claim(V, Bf, u), over_claim_without_the_note=over_claim(V, Bf, u, False))
    elif k == "bounty-netting-trace":
        Bp, T, A, nn, lam = n(v["pool"]), n(v["stolen"]), n(v["sources"]), n(v["at_claim"]), v["lambda"]
        E0, E1 = entitlement(Bp), entitlement(Bp - T)
        got = dict(entitlement_at_once=E0, entitlement_after_theft=E1, measured_over_claim=T,
                   fire_at_once=nn + min(E0 - nn, A),
                   payoff=T + nn + deferred(E1 - nn, A, T, lam),
                   payoff_0_3_3=T + nn + deferred(E1 - nn, A, T, lam, "0.3.3"))
        got["steal_then_fire_beats_firing_at_once"] = got["payoff"] > got["fire_at_once"]
        got["steal_then_fire_beats_firing_at_once_0_3_3"] = got["payoff_0_3_3"] > got["fire_at_once"]
    elif k == "funded-note-firing":
        rule = v["rule"]
        B = VC if rule == "0.3.4" else 0
        notes = VC
        out_note = 0
        for st in v["steps"]:
            op = st["op"]
            if op == "deposit":
                B += n(st["amount"])
                notes += n(st["amount"])
            elif op == "funded-note-spend":
                B -= BAC
                out_note = VC - BAC
                notes += out_note - VC
            if op != "activation":
                pass
            if n(st["balance"]) != B:
                got[f"steps[{op}].balance"] = B
            if n(st["notes"]) != notes:
                got[f"steps[{op}].notes"] = notes
            if op == "funded-note-spend":
                if n(st["output_note"]) != out_note:
                    got["steps.output_note"] = out_note
                if n(st["exempt_withdrawal"]) != BAC:
                    got["steps.exempt_withdrawal"] = BAC
        cl = [(n(c[0]), c[1], c[2]) for c in v["claims"]]
        paid, rest = settle(B, v["cutoff"], cl)
        got.update(balance_at_activation=VC if rule == "0.3.4" else 0, paid=[str(p) for p in paid],
                   rest=rest, alice_loss=cl[0][0] - paid[0], pool_holds_every_note=B >= notes)
        if v["cutoff"] != v["freeze_height"] - 96:
            got["cutoff"] = v["freeze_height"] - 96
    elif k in ("extraction-trace", "extraction-bound"):
        a, E, h_act = v["a"], v["e"], v["h_act"]
        phi = n(v.get("phi", "0"))
        fund = v.get("funded_note_fired", any(s["op"] == "funded-note-spend" for s in v.get("steps", [])))
        if "bound_0_3_4" in v:            # 0.4: SPEC-148's fee term replaces phi's
            b, Em, Ell = bound_04(a, E, fund, h_act)
            got = dict(bound=b, bound_0_3_4=bound_034(a, E, phi, fund, h_act)[0],
                       bound_0_3_3=bound_033(a, E, phi, h_act), e_last_matured=Ell)
            if "fee_term" in v:
                got["fee_term"] = fee_term(a, E, h_act)
        else:
            b, Em, Ell = bound_034(a, E, phi, fund, h_act)
            got = dict(bound=b, bound_0_3_3=bound_033(a, E, phi, h_act), e_last_matured=Ell)
        if k == "extraction-bound":
            got.update(e_m=Em, single_window_k_bound=bound_single_k(a, E, phi, fund, h_act))
        else:
            G = I = 0
            w = None
            ext = 0
            for i, st in enumerate(v["steps"]):
                h = st["h"]
                if (h - h_act) // WIN != w:
                    w, G, I = (h - h_act) // WIN, 0, 0
                K, Ks = KKs(w, h_act)
                amt = n(st["amount"])
                if st["op"] == "withdraw":
                    cls = classify(amt, G, I, K, Ks)
                    if cls != st["class"]:
                        got[f"steps[{i}].class"] = cls
                    if cls == "Immediate":
                        G, I, ext = G + amt, I + amt, ext + amt
                    elif cls == "Maturing":
                        G += amt
                        if st["spendable_from"] not in (h + MAT, h + 2 * MAT):
                            got[f"steps[{i}].spendable_from"] = h + MAT
                elif st["op"] == "spend-matured":
                    ext += amt
                elif st["op"] == "funded-note-spend":
                    if amt != BAC or st["class"] != "Exempt":
                        got[f"steps[{i}]"] = ("Exempt", BAC)
                    ext += amt
            got.update(extracted=ext, within_bound=ext <= b, within_bound_0_3_3=ext <= got["bound_0_3_3"])
    elif k == "fee-outflow":
        got = fee_outflow(n(v["fees"]), [n(x) for x in v["owed"]], n(v["k"]), g=n(v.get("g_before", 0)))
    elif k == "fee-outflow-window":
        K, x_fees = n(v["k"]), n(v["fees_per_block"])
        Kf = K * FEE_PERMILLE // 1000
        got = dict(kf=Kf, kf_block=Kf // WIN)
        if x_fees != v["transfers_per_block"] * n(v["fee_per_transfer"]):
            got["fees_per_block"] = v["transfers_per_block"] * n(v["fee_per_transfer"])
        got["af_block"] = af_of(K)
        for rule, sfx in (("0.4.2", ""), ("0.4.1", "_0_4_1"), ("0.4", "_0_4")):
            F, first, rsv, G = 0, None, 0, 0
            for j in range(v["blocks"]):
                r = fee_outflow(x_fees, [], K, F if rule == "0.4" else None,
                                af=None if rule == "0.4.2" else 0, g=G)
                G = r["g_after"]
                if first is None and r["paid"] < r["income"]:
                    first = j
                F, rsv = F + r["paid"], rsv + r["over_budget"]
            got.update({"first_block_over_budget" + sfx: first, "paid_in_window" + sfx: F})
            if not sfx:
                got.update(to_reserve_over_budget=rsv, excess_in_window=G)
    elif k == "fee-outflow-trace":
        got = fee_trace(v)
    elif k == "fee-budget":
        got = fee_budget(n(v["cap"]), v["permille"])
    elif k == "fee-budget-trace":
        got = fee_budget_trace(v)
    elif k == "pause-canary-trace":
        got = pause_trace(v)
    elif k == "fee-fill":
        got = fee_fill(v)
    elif k == "fee-excess-trace":
        got = fee_excess_trace(v)
    elif k == "canary-release-trace":
        got = release_trace(v)
    elif k == "system-canaries":
        got = system_canaries(v)
    elif k == "canary-reserve-rearm":
        got = reserve_rearm(v)
    elif k == "maturity-trigger":
        got = maturity_trigger(v)
    elif k == "settlement":
        cl = [(n(c[0]), c[1], c[2]) for c in v["claims"]]
        paid, R = settle(n(v["balance"]), v["cutoff"], cl)
        V = sum(c[0] for c in cl)
        O = max(0, V - n(v["balance"]))
        bc = [n(x) for x in v["bounty_claims"]]
        got = dict(paid=[str(p) for p in paid], rest=R, over_claim=O,
                   bounty=[str(x) for x in shares(bc, O, v["lambda"], n(v["outside"]) + R)])
    elif k == "bounty-shares":
        got = dict(paid=[str(x) for x in shares([n(x) for x in v["claims"]], n(v["over_claim"]),
                                                v["lambda"], n(v["available"]))])
    diff = {}
    for f, ours in got.items():
        if f not in v:
            if f.startswith(("steps", "outputs")):
                diff[f] = ("(trace)", ours)
            continue
        theirs = v[f]
        if isinstance(ours, bool) or isinstance(theirs, bool) or ours is None or theirs is None:
            same = theirs == ours
        elif isinstance(ours, list):
            same = [str(x) for x in theirs] == [str(x) for x in ours]
        else:
            same = int(theirs) == int(ours)
        if not same:
            diff[f] = (theirs, ours)
    return diff


def af_of(K, excess_permille=EXCESS_PERMILLE):
    """SPEC-167: af = floor(floor(K * OUTFLOW_FEE_EXCESS_PERMILLE / 1000) / OUTFLOW_WINDOW)."""
    return (K * excess_permille // 1000) // WIN


def fee_outflow(fees, owed, K, before=None, permille=FEE_PERMILLE, af=None, g=0):
    """§13.3.3 payment with §13.3.5's fee outflow for one block: 0.4.2 (SPEC-167) the base
    p0 = min(x, kf) and the excess e = min(x - p0, af, K - G) counted to G, G the window's gross
    outflow after the block's transactions (af = 0: 0.4.1, SPEC-156); 0.4 (`before` given) the
    window's Kf less what the window paid before the block."""
    Kf = K * permille // 1000
    kfb = Kf // WIN
    af = af_of(K) if af is None else af
    rs = fees * RESERVE_PERMILLE // 1000
    x = fees - rs
    p0 = min(x, kfb) if before is None else min(x, max(0, Kf - before))
    e = 0 if before is not None else max(0, min(x - p0, af, K - g))
    p = p0 + e
    hosts = [P * p // x for P in owed] if x else [0 for _ in owed]
    return dict(kf=Kf, kf_block=kfb, af_block=af, reserve_share=rs, income=x, base=p0, excess=e, paid=p,
                hosts=[str(h) for h in hosts], miner=p - sum(hosts), over_budget=x - p, g_before=g, g_after=g + e)


def fee_fill(v):
    """SPEC-167's table (§13.3.5): a block at fill_percent of §16.2's 4,345 bundled transfers at
    BASE_FEE, at RATCHET_C0 with G having room; paid under 0.4.2 and 0.4.1."""
    K = C0 * KP // 1000
    fees = n(v["fees"])
    got = {}
    if fees * 100 != v["fill_percent"] * 4345 * BASE_FEE:
        got["fees"] = v["fill_percent"] * 4345 * BASE_FEE // 100
    r, r1 = fee_outflow(fees, [], K), fee_outflow(fees, [], K, af=0)
    got.update(income=r["income"], paid=r["paid"], paid_0_4_1=r1["paid"], kf_block=r["kf_block"], af_block=r["af_block"],
               paid_permille_of_income=r["paid"] * 1000 // r["income"])
    return got


def fee_excess_trace(v):
    """SPEC-167's cost in units: each step a withdrawal (counted to G, or queued when G + a > K;
    the trace's withdrawals are within tau's class rules by construction, only G is read), then
    the block's fee outflow, the excess the block's last step on G."""
    K, kfb, af = v["k"], v["kf_block"], v["af_block"]
    G, got = 0, {}
    for i, st in enumerate(v["steps"]):
        a = st["withdraw"]
        cls = "queued" if G + a > K else "counted"
        if cls == "counted":
            G += a
        x = st["income"]
        p0 = min(x, kfb)
        e = max(0, min(x - p0, af, K - G))
        G += e
        mine = dict(withdrawal=cls, base=p0, excess=e, paid=p0 + e, to_reserve=x - p0 - e, g_after=G)
        for f, o in mine.items():
            if st[f] != o:
                got[f"steps[{i}].{f}"] = o
    if v["rule"] == "0.4.1" and af != 0:
        got["af_block"] = 0
    return got


def release_trace(v, floor_alone=False):
    """§13.2.1 since 0.4.2 (SPEC-163, R-1) as the vectors define their three rules: "0.4.2" the
    BRANCH_ID changes at every upgrade and a claim is valid only under the identifier of its
    block; "release-rule-not-followed" the identifier never changes; "anchor-height-floor" (as
    yugen-ref's ReleaseRule::AnchorFloor) the identifier changes AND a claim's anchor must be at
    or above its system's last clear. floor_alone=True: the models' `anchorfloor` (the
    alternative SPEC-163 option (b) rejects): the identifier unchanged, only the floor."""
    W, Pb, rule, br = v["window"], v["pause_blocks"], v["rule"], v["initial_branch"]
    fired, standing, cleared, end, frozen = set(), set(), {"A": 0, "B": 0}, 0, False
    got, results = {}, []
    for i, st in enumerate(v["steps"]):
        h = st["h"]
        if st["op"] == "upgrade":
            if rule == "0.4.2":       # since 0.4.3 (SPEC-174, V-4) the floor rule keeps the identifier
                br = st["new_branch"]
            re_ = []
            for j, s_ in enumerate("AB"):
                x = False
                if st["clear"][j]:
                    x = s_ in fired
                    fired.discard(s_)
                    standing.discard(s_)
                    cleared[s_] = h
                re_.append(x)
            r = "rearmed [" + ", ".join("true" if x else "false" for x in re_) + "]"
        else:
            s_, a = st["system"], st["anchor"]
            cb = st["claim_branch"]
            if floor_alone:
                cb = br                       # one identifier throughout

            if frozen:
                r = "Invalid(Frozen)"
            elif not (a < h and h - a <= W):
                r = "Invalid(Anchor)"
            elif cb != br:
                r = "Invalid(Branch)"
            elif rule == "anchor-height-floor" and a < cleared[s_]:
                r = "Invalid(AnchorFloor)"
            elif s_ in fired:
                r = "Invalid(AcceptedBefore)"
            else:
                fired.add(s_)
                if ({"A", "B"} - {s_}) & standing:
                    frozen, r = True, "Freeze"
                else:
                    end, r = max(end, h + Pb + 1), "Pause"
                standing.add(s_)
        results.append(r)
        mine = dict(result=r, branch_after=br, standing_after=["A" in standing, "B" in standing],
                    pause_end_after=end, frozen_after=frozen)
        for f, o in mine.items():
            if st.get(f) != o:
                got[f"steps[{i}].{f}"] = o
    return results if floor_alone else got


def maturity_trigger(v):
    """§13.3.5 at 0.4.3 (SPEC-170, SPEC-171; findings M-1, M-2), recomputed from the text and the
    models' FeeQueue reading ("0.4.3"): an output of block h reads what was counted to G in heights
    h - W .. h - 1 less the fee excess in them, against B at the start of block h (B0 less every
    debit of the blocks before h); M doubles when trigger * 1000 > B * permille. Beside it: 0.4.2
    (the excess included), the own-block reading (h - W + 1 .. h, less the excess), and for a
    served entry the reading at its queueing block."""
    W, P, M = v["window"], v["permille"], v["exit_maturity"]
    runs = [(a, b, n(c), n(e), n(d)) for a, b, c, e, d in v["runs"]]

    def col(lo, hi, f):
        return sum(f(c, e, d) * max(0, min(b, hi) - max(a, lo, 0) + 1) for a, b, c, e, d in runs)

    def b_start(h):
        return n(v["b0"]) - col(0, h - 1, lambda c, e, d: d)

    def mat(t, B):
        return 2 * M if t * 1000 > B * P else M

    got = {}
    for i, o in enumerate(v["outputs"]):
        h = o["h"]
        B = b_start(h)
        t = col(h - W, h - 1, lambda c, e, d: c - e)
        t42 = col(h - W, h - 1, lambda c, e, d: c)
        tow = col(h - W + 1, h, lambda c, e, d: c - e)
        mine = dict(b_start=B, trigger=t, blocks=mat(t, B), trigger_0_4_2=t42, blocks_0_4_2=mat(t42, B),
                    trigger_own_block=tow, blocks_own_block=mat(tow, B))
        if o["created_by"] == "served":
            q = o["queued_at"]
            Bq = b_start(q)
            tq = col(q - W, q - 1, lambda c, e, d: c - e)
            mine.update(b_start_when_queued=Bq, trigger_if_created_when_queued=tq,
                        blocks_if_created_when_queued=mat(tq, Bq))
        for f, x in mine.items():
            if f not in o or n(o[f]) != x:
                got[f"outputs[{i}].{f}"] = x
    return got


def system_canaries(v):
    """§13.2.1: a claim of a system whose record is standing is invalid; the other system's
    standing record makes a claim freeze; since 0.4.2 a release clears and re-arms (SPEC-163)."""
    fired, got = set(), {}
    for i, st in enumerate(v["steps"]):
        op = st["op"]
        if op.startswith("release"):
            fired.discard(op[-1])
            r = "ok"
        elif op in fired:
            r = "Invalid"
        else:
            r = "Freeze" if ({"A", "B"} - {op}) & fired else "Pause"
            fired.add(op)
        if r != st["result"]:
            got[f"steps[{i}].result"] = r
    return got


U64MAX = 2 ** 64 - 1


def reserve_rearm(v):
    """§13.3.4 since 0.4.2 (SPEC-164): Rc, unfired, free = max(0, Rc - unfired * BAC); a claim pays
    BAC and lowers unfired; a re-arm raises unfired and funds Rc up to unfired * BAC (result: the
    funding); a deferred payment pays min(amount, free)."""
    bac, Rc, unf, got = n(v["at_claim"]), 0, 0, {}
    free = lambda: max(0, Rc - unf * bac)
    for i, st in enumerate(v["steps"]):
        op, a = st["op"], n(st["amount"])
        if op == "init":
            Rc, unf, r = n(v["init"]), 4, None
        elif op == "claim":
            r = bac if unf > 0 and Rc >= bac else None
            if r is not None:
                Rc, unf = Rc - bac, unf - 1
        elif op == "rearm":
            unf += 1
            r = max(0, unf * bac - Rc)
            Rc += r
        else:
            r = min(a, free())
            Rc -= r
        mine = dict(result=None if r is None else str(r), balance=str(Rc), unfired=unf, free=str(free()))
        for f, o in mine.items():
            if st[f] != o:
                got[f"steps[{i}].{f}"] = o
        if Rc < unf * bac:
            got[f"steps[{i}].every_unfired_payable"] = False
    return got


def income(nt, fee):
    """Fee income of a block of nt transfers paying `fee` each (§13.3.3: the reserve share is
    floored on the block's total)."""
    F = nt * fee
    return F - F * RESERVE_PERMILLE // 1000


def most_within(kfb, fee):
    """The largest number of transfers a block at `fee` each whose fee income is within kfb
    (bounded search: income grows with nt)."""
    lo, hi = 0, kfb // (fee - fee * RESERVE_PERMILLE // 1000 - 1) + 2
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if income(mid, fee) <= kfb:
            lo = mid
        else:
            hi = mid - 1
    return lo


def fee_budget(c, permille=FEE_PERMILLE):
    """SPEC-156, SPEC-158, SPEC-167 at value cap c: K, Kf, kf, af, the forger's rate K + Kf (the
    excess is within K) and the binding loads (within kf; paid in full within kf + af)."""
    K = c * KP // 1000
    Kf = K * permille // 1000
    kfb = Kf // WIN
    af = af_of(K)
    return dict(k=K, kf=Kf, kf_block=kfb, af_block=af, excess_permille=EXCESS_PERMILLE,
                window_paid_at_most=WIN * kfb, window_excess_at_most=WIN * af, forger_rate_per_window=K + Kf,
                most_transfers_within_budget_at_base_fee=most_within(kfb, BASE_FEE),
                most_transfers_within_budget_at_8_base_fee=most_within(kfb, 8 * BASE_FEE),
                most_transfers_paid_in_full_at_base_fee=most_within(kfb + af, BASE_FEE),
                most_transfers_paid_in_full_at_8_base_fee=most_within(kfb + af, 8 * BASE_FEE))


def fee_budget_trace(v):
    """O-5's trace: block 0 carries honest income plus the miner's own, every later block honest
    income only; 0.4 one window budget Kf, 0.4.1 a budget kf per block. A block is short when it
    is paid less than min(x, kf)."""
    Kf, kfb, Wn = n(v["kf"]), n(v["kf_block"]), v["blocks"]
    hon, own = n(v["honest_income_per_block"]), n(v["own_income_block_0"])
    got = {}
    if not v["units"] and (Kf != (2_100_000_000_000 * KP // 1000) * FEE_PERMILLE // 1000 or kfb != Kf // WIN or Wn != WIN):
        got["kf"] = (2_100_000_000_000 * KP // 1000) * FEE_PERMILLE // 1000
    F, paid, short = 0, [], 0
    for j in range(Wn):
        x = hon + (own if j == 0 else 0)
        p = min(x, Kf - F) if v["rule"] == "0.4" else min(x, kfb)
        F += p
        paid.append(p)
        short += p < min(x, kfb)
    got.update(paid_block_0=paid[0], paid_blocks_after_0=sum(paid[1:]), blocks_short=short,
               every_miner_paid_its_share=short == 0, kf_block=Kf // Wn)
    return got


def pause_trace(v):
    """§13.3.7: the miners' signal (renews while paused, starts at h >= cool_end; cool_end = end +
    PAUSE_COOLDOWN) and a single-system canary claim (end = max(end, h + PAUSE_BLOCKS + 1); 0.4
    also cool_end = end + PAUSE_COOLDOWN, 0.4.1 leaves it, SPEC-157). Signals as one event
    (HALT_SIGNAL_NEED met)."""
    Pb, C = v["pause_blocks"], v["cooldown"]
    end = cool = 0
    got = {}
    for i, st in enumerate(v["steps"]):
        h = st["h"]
        if st["op"] == "signal":
            acc = h < end or h >= cool
            if acc:
                end, cool = h + Pb, h + Pb + C
        else:
            acc = True
            end = max(end, h + Pb + 1)
            if v["rule"] == "0.4":
                cool = end + C
        if (st["accepted"], st["end"], st["cool_end"]) != (acc, end, cool):
            got[f"steps[{i}]"] = (acc, end, cool)
    return got


def fee_trace(v):
    """The models' fees trace (units): per transfer one unit of fee income to the forger, at most
    Kf a window under 0.4 (kf null: 0.3.4, unbounded); a freeze at the start of block freeze_at
    voids what has not matured, the rest is spent first."""
    K, Ks, tau, M, Wn = v["k"], v["ks"], v["tau"], v["maturity"], v["window_blocks"]
    Kf = v["kf"]
    perblock = v.get("rule") == "0.4.1"
    kfb = v.get("kf_block")
    G = I = Fw = Fb = 0
    w = hb = None
    pend, ext, rsv, got = [], 0, 0, {}
    for i, st in enumerate(v["steps"]):
        h = st["h"]
        if h // Wn != w:
            w, G, I, Fw = h // Wn, 0, 0, 0
        if h != hb:
            hb, Fb = h, 0
        x = 1 if Kf is None else (min(1, kfb - Fb) if perblock else min(1, Kf - Fw))
        Fw += x
        Fb += x
        rsv += 1 - x
        if x:
            pend.append((h, x))
        if (st["fee_to_forger"], st["fee_to_reserve"]) != (x, 1 - x):
            got[f"steps[{i}].fee"] = (x, 1 - x)
        a = st["withdraw"]
        cls = "none" if a == 0 else ("queued" if G + a > K else
                                     "immediate" if (a <= tau and I + a <= Ks) else "maturing")
        if cls != st["class"]:
            got[f"steps[{i}].class"] = cls
        if cls == "immediate":
            G, I, ext = G + a, I + a, ext + a
        elif cls == "maturing":
            G += a
            pend.append((h, a))
    f = v["freeze_at"]
    ext += sum(x for c, x in pend if c + M <= f)
    voided = sum(x for c, x in pend if c + M > f)
    cap = K + (Kf or 0)
    got.update(extracted=ext, voided=voided, to_reserve=rsv, window_cap=cap, within_window_cap=ext <= cap)
    return got


def check_weight(v):
    """bundle_rules.json kinds weight and leaf-size: §16.2 W1 to W5 in order (W4's checks in the
    order weight, bytes, system A proof, system B proof). Returns {field: (vector, ours)}."""
    def run(lim):
        txs = v["txs"]
        if any(p > PROOF_BYTES_MAX for t in txs for p in t["proofs"]):
            return "ProofSize"
        if v["overhead"] + sum(t["bytes"] for t in txs) > BLOCK_BYTES_MAX:
            return "BlockBytes"
        if v["overhead"] + sum(t["bytes"] + sum(t["proofs"]) for t in txs) > W_MAX:
            return "Weight"
        for t in txs:
            if t["kind"] in LEAF_KINDS:
                if t["bytes"] + sum(t["proofs"]) > lim["reserve"]:
                    return "LeafWeight"
                if t["bytes"] > lim["bytes"]:
                    return "LeafBytes"
                if lim["a"] is not None:
                    for sysname, p in zip(LEAF_KINDS[t["kind"]], t["proofs"]):
                        if p > lim[sysname]:
                            return "LeafProofA" if sysname == "a" else "LeafProofB"
        w5 = [t for t in txs if t["kind"] in W5_KINDS]
        if sum(t["bytes"] + sum(t["proofs"]) for t in w5) > W_MAX - lim["reserve"]:
            return "BundleWeight"
        if sum(t["bytes"] for t in w5) > BLOCK_BYTES_MAX - lim["bytes"]:
            return "BundleBytes"
        return "ok"
    got = dict(result=run(LEAF_LIMITS["0.4"]))
    if v["kind"] == "leaf-size":
        L4 = LEAF_LIMITS["0.4"]
        got.update(result_0_3_4=run(LEAF_LIMITS["0.3.4"]), result_0_3_3=run(LEAF_LIMITS["0.3.3"]),
                   leaf_reserve=-(-(L4["a"] + L4["b"] + L4["bytes"]) // 1000) * 1000,
                   leaf_reserve_0_3_4=LEAF_LIMITS["0.3.4"]["reserve"], leaf_reserve_0_3_3=LEAF_LIMITS["0.3.3"]["reserve"],
                   leaf_proof_max_a=L4["a"], leaf_proof_max_b=L4["b"], leaf_bytes_reserve=L4["bytes"])
    return {f: (v[f], o) for f, o in got.items() if f in v and str(v[f]) != str(o)}


def load_weight(path=None):
    path = path or os.path.join(SPEC, "vectors", "bundle_rules.json")
    d = json.load(open(path))
    return d["spec_version"], [x for x in d["vectors"] if x["kind"] in ("weight", "leaf-size")]


def model_verdict(v):
    """The Horizon model (explicit-state) on a vector: does firing at once dominate?"""
    import mc
    import horizon as hz
    k = v["kind"]
    if k == "incentive-region":
        A, nn = n(v["sources"]), n(v["at_claim"])
        m = hz.Horizon("vec", net="fix", cap=n(v["cap"]), pool=n(v["pool"]), kp=v["outflow_cap_permille"],
                       ip=v["outflow_immediate_permille"], sf=v["bounty_freeze_permille"],
                       Bmin=n(v["bounty_min"]), now=nn, Ro=A + nn, Rcf=0, lam=v["lambda"], W=1,
                       M=v["maturity_windows"], horizon=v["windows"], L=n(v["unclaimed"]))
        return not mc.check(m).violations, v["firing_at_once_dominates"]
    return None


def load(path=None):
    path = path or os.path.join(SPEC, "vectors", "safety.json")
    d = json.load(open(path))
    return d["spec_version"], [x for x in d["vectors"] if x["kind"] in KINDS]


# ---- anchor.json (0.4.1): A-1 and A-2 ---------------------------------------------------
def forgery_window(Wa, d, dmax):
    """SPEC-160: honest blocks a forger has after its anchor block, winning a reorganisation of
    depth d (capped at REORG_DEPTH_MAX): Wa - 1 + min(d, dmax)."""
    return Wa - 1 + min(d, dmax)


def wallet_dropped(v, Wa=96):
    """SPEC-159 (§8.4): dropped when not on the chain and (the chain's block at the anchor height
    has another hash, or the anchor expired: the next block is above h_a + ANCHOR_WINDOW); the
    wallet waits while the chain has no block at the anchor height. The 0.4 reading: dropped when
    neither on the chain nor in the mempool."""
    ha, tip = v["anchor_height"], v["tip"]
    if v["on_chain"]:
        d = False
    elif tip < ha:
        d = False
    else:
        d = v["chain_block_hash_at_anchor"] != v["committed_block_hash"] or tip + 1 > ha + Wa
    valid_next = (not v["on_chain"] and tip >= ha and v["chain_block_hash_at_anchor"] == v["committed_block_hash"]
                  and tip + 1 <= ha + Wa)
    return dict(dropped=d, dropped_by_mempool_reading=not v["on_chain"] and not v["mempool_holds_it"],
                resubmit=valid_next and not v["mempool_holds_it"])


def wallet_remake(v, Wa=96):
    """SPEC-165 (§8.4): re-make the payment only when every transfer made for it is dropped."""
    ds = [wallet_dropped(dict(t, tip=v["tip"], mempool_holds_it=False), Wa)["dropped"] for t in v["made"]]
    return dict(dropped=ds, remake=bool(ds) and all(ds), remake_if_any_dropped=any(ds))


def wallet_remake_transfers(v, Wa=96):
    """SPEC-173 (§8.4 at 0.4.3, A-4): a transfer is made again only when every version of it
    (every transfer made spending the same nf_1) is dropped; judged transfer by transfer. Beside
    it the payment-wide reading (every transfer of the payment dropped)."""
    ds = [(t["nf_1"], wallet_dropped(dict(t, tip=v["tip"], mempool_holds_it=False), Wa)["dropped"]) for t in v["made"]]
    order = list(dict.fromkeys(nf for nf, _ in ds))
    return dict(remake=[nf for nf in order if all(d for x, d in ds if x == nf)],
                remake_payment_reading=bool(ds) and all(d for _, d in ds))


def withhold_max(Wa, R):
    """The Withhold model's largest honest-block count before a forgery that ends on the chain."""
    import mc
    from anchor import Withhold
    m = Withhold("vec", Wa=Wa, R=R)
    best, seen, stack = -1, set(), list(m.init())
    while stack:
        s = stack.pop()
        if s in seen:
            continue
        seen.add(s)
        if s.at and "F" in s.pub:
            best = max(best, s.at[1])
        stack.extend(t for _, t in m.next(s))
    return best


def withhold_replay(v):
    """Replays the forgery-window-trace in the Withhold model: publish h_a, honest blocks to
    fork_after, withhold, honest blocks to the last one before release, the attacker's blocks
    (the forgery first), release. Returns the model's fields."""
    from anchor import Withhold
    Wa, R = v["anchor_window"], v["reorg_depth"]
    m = Withhold("vec", Wa=Wa, R=R)
    s = next(m.init())

    def step(s, label):
        for lab, t in m.next(s):
            if lab == label:
                return t
        raise ValueError(f"no move {label!r} at {m.show(s)}")
    s = step(s, "release")
    hon = v["honest_blocks_before_release"]
    att = v["attacker_blocks"]
    for h in hon:
        if h == v["fork_after"] + 1:
            s = step(s, "withhold from here")
        s = step(s, "honest block")
    for h in att:
        s = step(s, "attacker block (withheld)" + (", with the forgery" if h == v["forgery_at"] else ""))
    s = step(s, "release")
    won = bool(s.at) and "F" in s.pub
    replaced = len(hon) - v["fork_after"]
    return dict(honest_blocks_of_time=s.at[1] if won else None,
                honest_blocks_of_time_without_reorganisation=Wa - 1, reorg_depth=replaced,
                forgery_on_chain=won)


def check_anchor(v):
    k = v["kind"]
    if k == "forgery-window":
        got = dict(honest_blocks=forgery_window(v["anchor_window"], v["reorg_depth"], v["reorg_depth_max"]))
        if v["anchor_window"] < 10 and v["reorg_depth"] <= 3:     # units: the model's maximum
            got["model_max"] = withhold_max(v["anchor_window"], v["reorg_depth"])
            if got["model_max"] != v["honest_blocks"]:
                return {"honest_blocks(model)": (v["honest_blocks"], got["model_max"])}
    elif k == "forgery-window-trace":
        got = withhold_replay(v)
        if not got.pop("forgery_on_chain"):
            return {"forgery_on_chain": (True, False)}
    elif k == "wallet-remake":
        got = wallet_remake(v)
    elif k == "wallet-remake-transfers":
        got = wallet_remake_transfers(v)
    else:
        got = wallet_dropped(v)
    return {f: (v[f], o) for f, o in got.items() if f in v and v[f] != o}


def load_anchor(path=None):
    path = path or os.path.join(SPEC, "vectors", "anchor.json")
    d = json.load(open(path))
    return d["spec_version"], [x for x in d["vectors"] if x.get("kind") in ANCHOR_KINDS]


def functional_checks():
    ver, vs = load()
    bad = [(v["kind"], v.get("name", i), check(v)) for i, v in enumerate(vs) if check(v)]
    inv = pool_cap_invariants(vs)
    wver, ws = load_weight()
    wbad = [(v["kind"], v["name"], check_weight(v)) for v in ws if check_weight(v)]
    aver, avs = load_anchor()
    abad = [(v["kind"], v.get("name", i), check_anchor(v)) for i, v in enumerate(avs) if check_anchor(v)]
    nb = sum(1 for v in vs if v["case"] == "block")
    return [(f"vectors/anchor.json {aver}: {len(avs)} forgery-window, forgery-window-trace, wallet-dropped, wallet-remake and wallet-remake-transfers vectors (A-1 against the Withhold model, A-2, A-3, SPEC-165 and SPEC-173 against §8.4)",
             not abad, f"{len(avs) - len(abad)} agree; disagreements: {abad}"),
            (f"vectors/safety.json {ver}: {len(vs)} pool-cap vectors (SPEC-227, SPEC-228) recomputed from §13.3.2 and §13.3.6",
             not bad and len(vs) >= 40, f"{len(vs) - len(bad)} agree; disagreements: {bad}"),
            (f"vectors/safety.json {ver}: over the {nb} pool-cap blocks, B falls by the running debit, no valid block passes a cap it started under, no withdrawal meets the cap, and rule DR refuses nothing the turnstile accepts",
             not inv, f"violations: {inv}"),
            (f"vectors/bundle_rules.json {wver}: {len(ws)} weight and leaf-size vectors recomputed from §16.2",
             not wbad, f"{len(ws) - len(wbad)} agree; disagreements: {wbad}")]


if __name__ == "__main__":
    import sys
    ver, vs = load(sys.argv[1] if len(sys.argv) > 1 else None)
    for i, v in enumerate(vs):
        d = check(v)
        print(("ok  " if not d else "DIFF"), v["kind"], v.get("name", i), d or "")
    for i, v in enumerate(load_anchor()[1]):
        d = check_anchor(v)
        print(("ok  " if not d else "DIFF"), v["kind"], v.get("name", i), d or "")
    for v in load_weight()[1]:
        d = check_weight(v)
        print(("ok  " if not d else "DIFF"), v["kind"], v["name"], d or "")
