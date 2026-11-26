"""Fees: the outflow bound of spec 0.3.4 §13.3.5 (SPEC-101, SPEC-128) with fee income phi > 0.

The earlier models (Outflow, Funded) set phi = 0. Here every forged transfer pays a fee from
the pool (§13.3.2: B changes by vb_in - vb_out - fee) and the forger, as the block's miner or
as the host of its own bundles (§13.3.3: up to HOST_SHARE_MAX_PERMILLE of the fees, paid by
the coinbase), receives `take` of it per transfer. Fee income is a coinbase output: it matures
like a withdrawal (M blocks) and a freeze voids it (§13.3.5 "Fees"); it does not count to G.

A forger has broken both systems at a height it chooses (move "forge"). Per block it makes up
to TPB forged transfers: "small" (withdraws tau), "large" (2 tau), "feeonly" (withdraws
nothing, pays the fee). The value cap is constant here (Outflow covers a rising cap). A freeze
comes at the start of a block the forger does not choose; maturing outputs and the queue are
voided, matured outputs are spent first.

Rules:
  feecap=None  spec 0.3.4: fee income is paid in full, outside G
  feecap=Kf    the fix of finding O-4: the fee income paid out of the pool in a window is at
               most Kf; a block's fee income beyond the window's remaining Kf goes to the
               canary reserve (not to the coinbase)
Properties:
  ExtractionWithinStatedBound   §13.3.5's bound with phi = TPB * take, the most fee income one
                                block pays the forger:  sum_{W(a,E)} Ks + sum_{W(a,Em)} (K - Ks)
                                + phi * max(0, Em - a)
  ExtractionWithinWindowCaps    what the outflow cap is for (S-5): at most K per window touched,
                                plus Kf per window under the fix
"""

from typing import NamedTuple


class FE(NamedTuple):
    h: int
    forge_h: int
    f: int
    win: tuple        # (index, G, I, fee income paid in the window)
    pend: tuple       # sorted (created, amount): maturing withdrawals and fee outputs
    queue: tuple
    extracted: int
    rsv: int          # fee income sent to the canary reserve by the fix


class Fees:
    def __init__(self, name, *, cap=8, kfrac=4, ksfrac=2, Wn=2, tau=1, M=2, horizon=6, tpb=2,
                 take=1, moves=("small", "large", "feeonly"), feecap=None):
        self.name = name
        self.K = cap // kfrac
        self.Ks = self.K // ksfrac
        self.Wn, self.tau, self.M, self.H, self.tpb = Wn, tau, M, horizon, tpb
        self.take, self.moves, self.feecap = take, moves, feecap
        self.phi = tpb * take
        self.invariants = [
            ("ExtractionWithinStatedBound", lambda s: s.extracted <= self.bound(s)),
            ("ExtractionWithinWindowCaps", lambda s: s.extracted <= self.caps(s)),
        ]

    def spans(self, s):
        """(windows touched by [a, E), windows touched by [a, Em), Em - a); Outflow's
        convention: a freeze acts at the start of block f, matured outputs spent first."""
        a = s.forge_h
        E = s.h if s.f < 0 else min(s.f, s.h)
        Em = s.h - self.M
        if s.f >= 0:
            Em = min(Em, s.f - self.M + 1)
        Em = min(Em, E)

        def nw(b):
            return (b - 1) // self.Wn - a // self.Wn + 1 if b > a else 0
        return nw(E), nw(Em), max(0, Em - a)

    def bound(self, s):
        if s.forge_h < 0:
            return 0
        nE, nEm, d = self.spans(s)
        if self.feecap is None:
            return self.Ks * nE + (self.K - self.Ks) * nEm + self.phi * d
        return self.Ks * nE + (self.K - self.Ks) * nEm + self.feecap * nEm

    def caps(self, s):
        if s.forge_h < 0:
            return 0
        nE, _, _ = self.spans(s)
        return (self.K + (self.feecap or 0)) * nE

    def init(self):
        yield FE(0, -1, -1, (0, 0, 0, 0), (), (), 0, 0)

    def show(self, s):
        return (f"h={s.h} break={s.forge_h} freeze={s.f} window(idx,G,I,fees)={s.win} K={self.K} "
                f"Ks={self.Ks} maturing={list(s.pend)} queue={list(s.queue)} extracted={s.extracted} "
                f"to_reserve={s.rsv} stated_bound={self.bound(s)} window_caps={self.caps(s)}")

    def next(self, s):
        if s.h >= self.H:
            return
        for freeze in ((False, True) if (s.f < 0 and s.forge_h >= 0) else (False,)):
            yield from self.block(s, freeze)

    def block(self, s, freeze):
        h = s.h
        idx = h // self.Wn
        st = s if s.win[0] == idx else s._replace(win=(idx, 0, 0, 0))
        pre = []
        if freeze:
            st = st._replace(f=h, pend=tuple(p for p in st.pend if p[0] + self.M <= h), queue=())
            pre.append("FREEZE")
        gain = sum(p[1] for p in st.pend if p[0] + self.M <= h)
        st = st._replace(pend=tuple(p for p in st.pend if p[0] + self.M > h),
                         extracted=st.extracted + gain)
        if gain:
            pre.append(f"spend matured +{gain}")
        if st.f < 0:
            q = list(st.queue)
            _, G, I, Fw = st.win
            served = []
            while q and G + q[0] <= self.K:
                a = q.pop(0)
                G += a
                served.append((h, a))
            if served:
                pre.append(f"serve {[a for _, a in served]}")
                st = st._replace(win=(idx, G, I, Fw), queue=tuple(q),
                                 pend=tuple(sorted(st.pend + tuple(served))))
        seqs = [((), st)]
        results = [((), st)]
        for _ in range(self.tpb):
            nxt = []
            for seq, cur in seqs:
                menu = ["forge"] if cur.forge_h < 0 else (list(self.moves) if cur.f < 0 else [])
                for m in menu:
                    nxt.append((seq + (m,), self.apply(cur, m, h)))
            seqs = nxt
            results.extend(nxt)
        for seq, cur in results:
            yield (f"Block {h}: " + ", ".join(pre + [FMT[m] for m in seq] or ["(empty)"]),
                   cur._replace(h=h + 1))

    def apply(self, s, m, h):
        if m == "forge":
            return s._replace(forge_h=h)
        idx, G, I, Fw = s.win
        a = {"small": self.tau, "large": 2 * self.tau, "feeonly": 0}[m]
        # the fee: income to the forger, capped by the window's fee budget under the fix
        x = self.take if self.feecap is None else min(self.take, self.feecap - Fw)
        rsv = s.rsv + (self.take - x)
        pend = tuple(sorted(s.pend + ((h, x),))) if x > 0 else s.pend
        Fw = Fw + (x if self.feecap is not None else 0)
        s = s._replace(pend=pend, rsv=rsv, win=(idx, G, I, Fw))
        if a == 0:
            return s
        if G + a > self.K:
            return s._replace(queue=s.queue + (a,))
        if a <= self.tau and I + a <= self.Ks:
            return s._replace(win=(idx, G + a, I + a, Fw), extracted=s.extracted + a)
        return s._replace(win=(idx, G + a, I, Fw), pend=tuple(sorted(s.pend + ((h, a),))))


FMT = {"forge": "BREAK", "small": "forged transfer: withdraw 1 + fee",
       "large": "forged transfer: withdraw 2 + fee", "feeonly": "forged transfer: fee only"}

CONFIGS = [
    # Spec 0.3.4 with phi > 0: the stated bound holds with phi the most fee income one block
    # pays the forger, but fee income is outside G, so the forger takes more than K per window.
    dict(name="fees/spec 0.3.4, fee income outside G: the bound with phi holds, the window cap does not (O-4)",
         model=lambda: Fees("fees/spec"), expect={"ExtractionWithinWindowCaps"}),
    dict(name="fees/O-4 fix: fee income paid out at most Kf per window, the rest to the canary reserve",
         model=lambda: Fees("fees/fix", feecap=1), expect=set()),
]


# ==========================================================================================
# Spec 0.4 (SPEC-148) as specified: the fee budget Kf = floor(K * OUTFLOW_FEE_PERMILLE / 1000)
# at OUTFLOW_FEE_PERMILLE = 1000 (Kf = K), computed per block on the block's fee income x
# (§13.3.3: p = min(x, Kf - F_w)), the forger paid as the block's miner (p) or only as the host
# of its own bundles (floor(P_s * p / x), P_s = floor(HOST_SHARE * x / 1000)), the excess x - p
# to the canary reserve, F_w in the undo record (disconnect restores it), reorganisations of
# depth up to R. The reserve share is 0 at these unit amounts (floor(x * 20 / 1000) = 0).
#
# kfmode:  "window"  spec 0.4: one budget Kf per window, F_w kept and undone
#          "block"   finding O-5's fix: each block's own budget floor(Kf / OUTFLOW_WINDOW),
#                    no F_w
# undo_fw: False reproduces a node whose undo record leaves F_w out (0.4 before `e908dc8`).
# ==========================================================================================

class F4(NamedTuple):
    h: int
    forge_h: int
    f: int
    win: tuple        # (index, G, I, F_w)
    pend: tuple       # sorted (created, amount): maturing withdrawals and fee outputs
    queue: tuple
    extracted: int
    pays: tuple       # (window index, p) of every block on the current chain
    stack: tuple      # undo records: the state before each of the last R connected blocks
    dq: int = 0       # docs/fee-budget-options.md option (i): the deferred fee balance;
                      # option (iii): the window's fee income so far
    kfw: int = 0      # option (iii): the window's budget per block (0: not used)


class Fees04:
    def __init__(self, name, *, cap=8, kfrac=4, ksfrac=2, permille=1000, Wn=2, tau=1, M=2,
                 horizon=6, tpb=2, take=1, host_permille=500, R=1, kfmode="window",
                 undo_fw=True, moves=("small", "large", "feeonly"), strict=False, af=0, void_dq=True,
                 kfmax=None, gup=2):
        self.name = name
        # kfmode "scaled": option (iii), window w's budget per block min(kfmax, gup * kf(w-1),
        # max(kf, ceil(X(w-1) / Wn))), X the fee income of window w-1 (the forger's, here)
        self.kfmax, self.gup = kfmax, gup
        # kfmode "gcap": option (v), excess over kf paid within a per-block allowance af, counted
        # to G; "smooth": option (i), the excess deferred to later blocks (dq), voided at the
        # freeze when void_dq
        self.af, self.void_dq = af, void_dq
        self.K = cap // kfrac
        self.Ks = self.K // ksfrac
        self.Kf = self.K * permille // 1000
        self.kfb = self.Kf // Wn
        self.Wn, self.tau, self.M, self.H, self.tpb, self.take = Wn, tau, M, horizon, tpb, take
        self.hp, self.R, self.kfmode, self.undo_fw, self.moves = host_permille, R, kfmode, undo_fw, moves
        self.invariants = [
            ("ExtractionWithinStatedBound", lambda s: s.extracted <= self.bound(s)),
            ("ExtractionWithinWindowCaps", lambda s: s.extracted <= self.caps(s)),
            ("FeePaidWithinBudget", self.within_budget),
        ]
        if kfmode == "window":
            self.invariants.append(("FwMatchesChain", lambda s: s.win[3] == sum(p for i, p in s.pays if i == s.win[0])))
        if kfmode == "smooth":
            # option (i): no fee income is paid at or after the freeze (frozen mode settles; a
            # deferred balance paid on would outlive it)
            self.invariants.append(("NoFeeIncomeAfterFreeze",
                                    lambda s: s.f < 0 or all(c < s.f for c, _ in s.pend)))
        if kfmode == "scaled":
            self.invariants.append(("ExtractionWithinRampBound", lambda s: s.extracted <= self.ramp_bound(s)))
        if strict:
            # attainment: is K + Kf a window ever reached? (expected violated)
            self.invariants.append(("ExtractionBelowWindowCaps",
                                    lambda s: s.forge_h < 0 or s.extracted < self.caps(s)))

    def within_budget(self, s):
        tot = {}
        for i, p in s.pays:
            tot[i] = tot.get(i, 0) + p
        return all(v <= self.Kf for v in tot.values())

    spans = Fees.spans

    def ramp_bound(self, s):
        """Option (iii): the bound with window i's fee term Wn * min(kfmax, kf * gup^i)."""
        if s.forge_h < 0:
            return 0
        nE, nEm, _ = self.spans(s)
        fee = sum(self.Wn * min(self.kfmax, self.kfb * self.gup ** i) for i in range(nEm))
        return self.Ks * nE + (self.K - self.Ks) * nEm + fee

    def bound(self, s):
        if s.forge_h < 0:
            return 0
        nE, nEm, _ = self.spans(s)
        return self.Ks * nE + (self.K - self.Ks) * nEm + self.Kf * nEm

    def caps(self, s):
        if s.forge_h < 0:
            return 0
        return (self.K + self.Kf) * self.spans(s)[0]

    def init(self):
        yield F4(0, -1, -1, (0, 0, 0, 0), (), (), 0, (), ())

    def show(self, s):
        return (f"h={s.h} break={s.forge_h} freeze={s.f} window(idx,G,I,F_w)={s.win} K={self.K} "
                f"Ks={self.Ks} Kf={self.Kf} maturing={list(s.pend)} queue={list(s.queue)} "
                f"extracted={s.extracted} fee_paid_per_block={list(s.pays)} undo_depth={len(s.stack)} "
                f"bound={self.bound(s)} window_caps={self.caps(s)}")

    def next(self, s):
        if s.stack:
            t = s.stack[-1]._replace(stack=s.stack[:-1])
            if not self.undo_fw and t.win[0] == s.win[0]:
                t = t._replace(win=t.win[:3] + (s.win[3],))
            yield (f"Disconnect block {s.h - 1}", t)
        if s.h >= self.H:
            return
        for freeze in ((False, True) if (s.f < 0 and s.forge_h >= 0) else (False,)):
            yield from self.block(s, freeze)

    def block(self, s, freeze):
        h = s.h
        idx = h // self.Wn
        snap = s._replace(stack=())
        stack = (s.stack + (snap,))[-self.R:] if self.R else ()
        st = s if s.win[0] == idx else s._replace(win=(idx, 0, 0, 0))
        if self.kfmode == "scaled" and s.win[0] != idx:
            kprev = s.kfw or self.kfb
            st = st._replace(kfw=min(self.kfmax, self.gup * kprev, max(self.kfb, -(-s.dq // self.Wn))), dq=0)
        pre = []
        if freeze:
            st = st._replace(f=h, pend=tuple(p for p in st.pend if p[0] + self.M <= h), queue=(),
                             dq=0 if (self.void_dq and self.kfmode == "smooth") else st.dq)
            pre.append("FREEZE")
        gain = sum(p[1] for p in st.pend if p[0] + self.M <= h)
        st = st._replace(pend=tuple(p for p in st.pend if p[0] + self.M > h), extracted=st.extracted + gain)
        if gain:
            pre.append(f"spend matured +{gain}")
        if st.f < 0:
            q = list(st.queue)
            _, G, I, Fw = st.win
            served = []
            while q and G + q[0] <= self.K:
                a = q.pop(0)
                G += a
                served.append((h, a))
            if served:
                pre.append(f"serve {[a for _, a in served]}")
                st = st._replace(win=(idx, G, I, Fw), queue=tuple(q), pend=tuple(sorted(st.pend + tuple(served))))
        seqs = [((), st)]
        results = [((), st)]
        for _ in range(self.tpb):
            nxt = []
            for seq, cur in seqs:
                menu = ["forge"] if cur.forge_h < 0 else (list(self.moves) if cur.f < 0 else [])
                for m in menu:
                    nxt.append((seq + (m,), self.apply(cur, m, h)))
            seqs = nxt
            results.extend(nxt)
        for seq, cur in results:
            ntx = sum(1 for m in seq if m != "forge")
            roles = ("miner", "host") if ntx else ("miner",)
            for role in roles:
                t, note = self.pay_fees(cur, ntx, role, h, idx)
                lab = ", ".join(pre + [FMT[m] for m in seq] + ([note] if note else [])) or "(empty)"
                yield (f"Block {h}: " + lab, t._replace(h=h + 1, stack=stack))

    def pay_fees(self, s, ntx, role, h, idx):
        x = ntx * self.take
        _, G, I, Fw = s.win
        rec = None
        if self.kfmode == "window":
            p = min(x, self.Kf - Fw)
        elif self.kfmode == "block":
            p = min(x, self.kfb)
        elif self.kfmode == "gcap":
            p0 = min(x, self.kfb)
            e = max(0, min(x - p0, self.af, self.K - G))
            G, p, rec = G + e, p0 + e, p0
        elif self.kfmode == "scaled":
            p = min(x, s.kfw or self.kfb)
            s = s._replace(dq=s.dq + x)
        elif self.kfmode == "smooth":
            avail = x + s.dq
            p = min(avail, self.kfb)
            s = s._replace(dq=avail - p)
            x = max(x, p)                     # the miner is paid p (deferred income included)
        else:
            p = x
        if role == "miner":
            got = p
        else:
            P = self.hp * x // 1000
            got = P * p // x if x else 0
        pend = tuple(sorted(s.pend + ((h, got),))) if got else s.pend
        s = s._replace(win=(idx, G, I, Fw + (p if self.kfmode == "window" else 0)), pend=pend,
                       pays=s.pays + ((idx, p if rec is None else rec),))
        note = f"fee income {x}: paid {p} (forger as {role} gets {got}), reserve {x - p}" if x else ""
        return s, note

    def apply(self, s, m, h):
        if m == "forge":
            return s._replace(forge_h=h)
        idx, G, I, Fw = s.win
        a = {"small": self.tau, "large": 2 * self.tau, "feeonly": 0}[m]
        if a == 0:
            return s
        if G + a > self.K:
            return s._replace(queue=s.queue + (a,))
        if a <= self.tau and I + a <= self.Ks:
            return s._replace(win=(idx, G + a, I + a, Fw), extracted=s.extracted + a)
        return s._replace(win=(idx, G + a, I, Fw), pend=tuple(sorted(s.pend + ((h, a),))))


def max_per_window(model):
    """The largest extraction at any reachable state, by the number of windows touched since the
    break (nE), and the largest increase of extraction inside one window (spends of matured
    outputs counted in the window they are spent)."""
    import mc
    from collections import deque
    seen = set()
    best = {}
    dq = deque(model.init())
    while dq:
        s = dq.popleft()
        if s in seen:
            continue
        seen.add(s)
        if s.forge_h >= 0:
            nE = model.spans(s)[0]
            best[nE] = max(best.get(nE, 0), s.extracted)
        for _, t in model.next(s):
            if t not in seen:
                dq.append(t)
    return best


# The miner's inclusion incentive under a window budget (finding O-5). One window of Wn blocks;
# every block carries honest transfers with fee income `honest`; the miner of the first block
# may add transfers of its own paying `self_fee` of fee income from its own notes (it is paid
# that back as the miner while the budget lasts, so its cost is the reserve share only).
# Property: every block's miner is paid at least min(x, floor(Kf / Wn)) of its fee income x.

class FI(NamedTuple):
    j: int
    Fw: int
    worst: int        # -1 while every block so far was paid its guaranteed share; else the block


class FeeIncentive:
    def __init__(self, name, *, Kf=4, Wn=4, honest=1, self_fees=(0, 1, 2, 3, 4), kfmode="window"):
        self.name, self.Kf, self.Wn, self.honest, self.self_fees, self.kfmode = name, Kf, Wn, honest, self_fees, kfmode
        self.kfb = Kf // Wn
        self.invariants = [("EveryMinerPaidItsShare", lambda s: s.worst < 0)]

    def init(self):
        yield FI(0, 0, -1)

    def show(self, s):
        return f"block={s.j} F_w={s.Fw} Kf={self.Kf} per-block share={self.kfb} unpaid_block={s.worst}"

    def next(self, s):
        if s.j >= self.Wn:
            return
        for sf in (self.self_fees if s.j == 0 else (0,)):
            x = self.honest + sf
            p = min(x, self.Kf - s.Fw) if self.kfmode == "window" else min(x, self.kfb)
            ok = p >= min(x, self.kfb)
            lab = (f"Block {s.j}: honest fee income {self.honest}" + (f", the miner's own transfers {sf}" if sf else "")
                   + f": paid {p}, to the reserve {x - p}")
            yield (lab, FI(s.j + 1, s.Fw + p, s.worst if (ok or s.worst >= 0) else s.j))


CONFIGS += [
    dict(name="fees/0.4 as specified: Kf = K (permille 1000), miner or host, F_w undone on disconnect, reorg depth 1",
         model=lambda: Fees04("fees/0.4"), expect=set()),
    dict(name="fees/0.4, reorg depth 2",
         model=lambda: Fees04("fees/0.4-R2", R=2, horizon=5), expect=set()),
    dict(name="fees/0.4 without F_w in the undo record: the window's fee total drifts from the chain",
         model=lambda: Fees04("fees/0.4-nofw", undo_fw=False), expect={"FwMatchesChain"}),
    dict(name="fees/0.4 attainment: K + Kf in a window is reached (2K at permille 1000)",
         model=lambda: Fees04("fees/0.4-strict", strict=True), expect={"ExtractionBelowWindowCaps"}),
    dict(name="fees/0.4 at permille 500 (Kf = K/2)",
         model=lambda: Fees04("fees/0.4-500", permille=500), expect=set()),
    dict(name="fees/O-5 fix: per-block budget floor(Kf / OUTFLOW_WINDOW), no F_w",
         model=lambda: Fees04("fees/perblock", kfmode="block", cap=16, horizon=5), expect=set()),
    dict(name="fees/O-5: under the window budget the first block's miner can take every later miner's fee income",
         model=lambda: FeeIncentive("incentive/window"), expect={"EveryMinerPaidItsShare"}),
    dict(name="fees/O-5 fix: per-block budget, every miner paid its share",
         model=lambda: FeeIncentive("incentive/block", kfmode="block"), expect=set()),
]


def functional_checks():
    m = Fees04("fees/0.4-max")
    best = max_per_window(m)
    want = {n: (m.K + m.Kf) * n for n in best}
    ok = all(best[n] <= want[n] for n in best)
    yield ("fees/0.4: largest extraction by windows touched (K = 2, Kf = 2)", ok,
           f"by windows touched {dict(sorted(best.items()))} against (K + Kf) per window {dict(sorted(want.items()))}")


# ==========================================================================================
# yugen-spec 0.4.1 (SPEC-156, SPEC-158): the budget per block kf = floor(Kf / OUTFLOW_WINDOW)
# at OUTFLOW_FEE_PERMILLE = 250. Units K = 8, Ks = 4, Kf = 2, windows of 2 blocks: kf = 1.
# ==========================================================================================

CONFIGS += [
    dict(name="fees/0.4.1: per-block budget kf at permille 250 (K 8, Kf 2, kf 1), miner or host, reorg depth 1",
         model=lambda: Fees04("fees/0.4.1", kfmode="block", cap=32, permille=250, horizon=5), expect=set()),
]


# The inclusion incentive under uneven honest load, with a fee-recycling miner in any block
# (question (a) of the 0.4.1 re-check). One window of Wn blocks; block j carries honest fee
# income h_j in 0..HMAX (chosen per block) and its miner may add transfers of its own paying
# s_j in 0..SMAX from its own notes. Rule "window" (0.4: one budget Kf, F_w) or "block" (0.4.1:
# each block min(x, kf)). Properties:
#   PaidIndependentOfOtherBlocks  every block's miner is paid min(x_j, kf) whatever the others hold
#   RecyclerNeverGains            what a miner's own transfers add to its pay never exceeds their
#                                 fees: p(h + s) - p(h) <= s  (its notes come back at most in full)
#   OthersNeverLose               no miner is paid less because an earlier miner recycled fees

class FL(NamedTuple):
    j: int
    Fw: int          # paid in the window so far (rule "window")
    Fw0: int         # the same in the counterfactual where nobody recycled
    bad_indep: bool
    bad_gain: bool
    bad_others: bool


class FeeLoad:
    def __init__(self, name, *, Kf=6, Wn=3, HMAX=2, SMAX=3, rule="block"):
        self.name, self.Kf, self.Wn, self.HMAX, self.SMAX, self.rule = name, Kf, Wn, HMAX, SMAX, rule
        self.kfb = Kf // Wn
        self.invariants = [
            ("PaidIndependentOfOtherBlocks", lambda s: not s.bad_indep),
            ("RecyclerNeverGains", lambda s: not s.bad_gain),
            ("OthersNeverLose", lambda s: not s.bad_others),
        ]

    def pay(self, x, Fw):
        return min(x, self.Kf - Fw) if self.rule == "window" else min(x, self.kfb)

    def init(self):
        yield FL(0, 0, 0, False, False, False)

    def show(self, s):
        return (f"block={s.j} F_w={s.Fw} F_w(no recycling)={s.Fw0} Kf={self.Kf} kf={self.kfb} "
                f"violations: independence={s.bad_indep} gain={s.bad_gain} others={s.bad_others}")

    def next(self, s):
        if s.j >= self.Wn:
            return
        for h in range(self.HMAX + 1):
            for sf in range(self.SMAX + 1):
                p = self.pay(h + sf, s.Fw)
                p_own0 = self.pay(h, s.Fw)            # same history, this miner does not recycle
                p_cf = self.pay(h, s.Fw0)             # nobody recycled, ever
                t = s._replace(j=s.j + 1, Fw=s.Fw + p, Fw0=s.Fw0 + p_cf,
                               bad_indep=s.bad_indep or p != min(h + sf, self.kfb),
                               bad_gain=s.bad_gain or p - p_own0 > sf,
                               bad_others=s.bad_others or (sf == 0 and p < p_cf))
                yield (f"Block {s.j}: honest income {h}, own {sf}: paid {p}", t)


CONFIGS += [
    dict(name="fees/option (v): excess over kf paid within AF a block and counted to G: the forger's bound K + Kf unchanged",
         model=lambda: Fees04("fees/opt-gcap", kfmode="gcap", af=2, cap=32, permille=250, horizon=5), expect=set()),
    dict(name="fees/option (i): excess deferred to later blocks, the deferred balance voided at the freeze",
         model=lambda: Fees04("fees/opt-smooth", kfmode="smooth", cap=32, permille=250, horizon=5), expect=set()),
    dict(name="fees/option (i) without voiding the deferred balance: fee payouts outlive the freeze",
         model=lambda: Fees04("fees/opt-smooth-novoid", kfmode="smooth", void_dq=False, cap=32, permille=250, horizon=5),
         expect={"NoFeeIncomeAfterFreeze"}),
    dict(name="fees/option (iii): budget scaled by the last window's fee income, ceiling 2 kf, doubling: within the ramp bound, above Kf a window",
         model=lambda: Fees04("fees/opt-scaled", kfmode="scaled", kfmax=2, cap=32, permille=250, horizon=6, R=0),
         expect={"FeePaidWithinBudget"}),
    dict(name="fees/uneven load and a recycler in any block, 0.4 window budget: O-5 (paid by order, others lose)",
         model=lambda: FeeLoad("load/window", rule="window"),
         expect={"PaidIndependentOfOtherBlocks", "OthersNeverLose"}),
    dict(name="fees/uneven load and a recycler in any block, 0.4.1 per-block budget: clean",
         model=lambda: FeeLoad("load/block", rule="block"), expect=set()),
]


def design_load_readings(loads, kfb_of_F):
    """Question (a): the fee constraint's F_h read per block. For a window whose blocks carry fee
    income `loads` (one per block), F_h taken as OUTFLOW_WINDOW x the fullest block pays every
    block in full; F_h taken as the window's total (the average block) cuts every block above the
    average. Returns {reading: (kf, blocks cut, income not paid)}."""
    Wn = len(loads)
    out = {}
    for reading, Fh in (("fullest block", Wn * max(loads)), ("window total", sum(loads))):
        kfb = kfb_of_F(Fh)
        cut = [x - min(x, kfb) for x in loads]
        out[reading] = (kfb, sum(1 for c in cut if c), sum(cut))
    return out


_fc_04 = functional_checks


def functional_checks():
    yield from _fc_04()
    loads = [1, 1, 1, 5]                      # a burst in one block of four
    r = design_load_readings(loads, lambda Fh: Fh // len(loads))
    ok = r["fullest block"][1] == 0 and r["window total"][1] > 0
    yield ("fees/0.4.1 question (a): F_h as OUTFLOW_WINDOW x the fullest block pays every block in full; the window total does not",
           ok, f"loads {loads}: {r}")
    m = Fees04("fees/0.4.1-max", kfmode="block", cap=32, permille=250, horizon=5)
    best = max_per_window(m)
    want = {n_: (m.K + m.Kf) * n_ for n_ in best}
    yield ("fees/0.4.1: largest extraction by windows touched (K = 8, Kf = 2, kf = 1)",
           all(best[n_] <= want[n_] for n_ in best),
           f"by windows touched {dict(sorted(best.items()))} against (K + Kf) per window {dict(sorted(want.items()))}")
