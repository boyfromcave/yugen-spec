"""FeeOptions: alternatives to yugen-spec 0.4.1's fee budget per block (SPEC-156, SPEC-158), for
the lead's design question (docs/fee-budget-options.md). The honest side: miners, their honest
fee income, a fee-recycling miner, honest withdrawals. The forger's side (extraction bounds) is
checked in models/fees.py (Fees04 kfmode "gcap" and "smooth").

WN windows of Wn blocks. In every block the honest transfers bring fee income h in 0..HMAX (the
miner may leave them out), honest withdrawals ask for w in WDS, and the block's miner may add
transfers of its own paying s in 0..SMAX from its own notes (a recycler). A counterfactual run
with the same h and w and no recycling is carried in the state.

Modes (units: base budget kfb0 per block, gross cap K per window):
  "block"       0.4.1 (option iv): p = min(x, kfb0), the rest to the reserve
  "smooth"      option (i): the excess goes to a deferred balance D; p = min(x + D, kfb0)
  "smoothprop"  option (i'): D paid only alongside the block's own income: p = min(x + min(D, x), kfb0)
  "gcap"        option (v): the excess over kfb0 is paid up to AF a block while G has room, and
                counted to G (honest withdrawals first, in the block)
  "rebalance"   option (vi): a fixed share of K moved to fees: withdrawals within K - Wn*AF a
                window, p = min(x, kfb0 + AF)
  "scaled"      option (iii): window w's budget kfb(w) = min(KFMAX, G_UP * kfb(w-1),
                max(kfb0, ceil(X(w-1) / Wn))), X the previous window's fee income (before the
                budget); kfb(0) = kfb0
  (option (ii), a higher permille, is "block" with a larger kfb0.)
Properties:
  RecyclerNeverGains      in any block, what the miner's own transfers add to its pay is at most
                          their fees: p(h + s) - p(h) <= s
  PayRequiresInclusion    a miner that includes no Yugen transfer is paid no Yugen fee income
  BaseGuaranteed          every block is paid at least min(x, kfb0) (0.4.1's pay), whatever others did
  OthersNeverLose         a miner that does not recycle is paid no less than in the run where
                          nobody recycled
  WithdrawalsAsInStatusQuo honest withdrawals are served in their window as under 0.4.1
"""

from typing import NamedTuple


class FO(NamedTuple):
    j: int
    D: int
    G: int
    Gq: int          # status-quo G (withdrawals only, limit K)
    kfb: int
    X: int
    cf: tuple        # counterfactual (D, G, kfb, X) without recycling
    flags: frozenset


class FeeOptions:
    def __init__(self, name, *, mode="block", Wn=2, WN=2, kfb0=2, K=4, AF=1, KFMAX=4, G_UP=2,
                 HMAX=2, SMAX=2, WDS=(0, 2)):
        self.name, self.mode, self.Wn, self.WN, self.kfb0, self.K, self.AF = name, mode, Wn, WN, kfb0, K, AF
        self.KFMAX, self.G_UP, self.HMAX, self.SMAX, self.WDS = KFMAX, G_UP, HMAX, SMAX, WDS
        names = ["RecyclerNeverGains", "PayRequiresInclusion", "BaseGuaranteed", "OthersNeverLose",
                 "WithdrawalsAsInStatusQuo"]
        self.invariants = [(n, (lambda n: lambda s: n not in s.flags)(n)) for n in names]

    def init(self):
        yield FO(0, 0, 0, 0, self.kfb0, 0, (0, 0, self.kfb0, 0), frozenset())

    def show(self, s):
        return (f"block={s.j} window={s.j // self.Wn} D={s.D} G={s.G} kf={s.kfb} X={s.X} "
                f"counterfactual(D,G,kf,X)={s.cf} violated={sorted(s.flags)}")

    def step(self, st, h, w, s):
        """One block from st = (D, G, kfb, X): returns (pay, withdrawal served, new st)."""
        D, G, kfb, X = st
        x = h + s
        m = self.mode
        served = 0
        if m in ("block", "scaled"):
            p = min(x, kfb)
        elif m == "smooth":
            p = min(x + D, kfb)
            D = D + x - p
        elif m == "smoothprop":
            p = min(x + min(D, x), kfb)
            D = D + x - p
        elif m == "gcap":
            if G + w <= self.K:
                G, served = G + w, w
            p0 = min(x, kfb)
            e = max(0, min(x - p0, self.AF, self.K - G))
            G, p = G + e, p0 + e
        elif m == "rebalance":
            if G + w <= self.K - self.Wn * self.AF:
                G, served = G + w, w
            p = min(x, kfb + self.AF)
        if m != "gcap" and m != "rebalance":
            if G + w <= self.K:
                G, served = G + w, w
        return p, served, (D, G, kfb, X + x)

    def roll(self, st, j):
        """At a window boundary: G resets; the scaled budget is recomputed."""
        D, G, kfb, X = st
        if (j + 1) % self.Wn:
            return st
        if self.mode == "scaled":
            kfb = min(self.KFMAX, self.G_UP * kfb, max(self.kfb0, -(-X // self.Wn)))
        return (D, 0, kfb, 0)

    def next(self, s):
        if s.j >= self.Wn * self.WN:
            return
        cur = (s.D, s.G, s.kfb, s.X)
        for h in range(self.HMAX + 1):
            for w in self.WDS:
                for sf in range(self.SMAX + 1):
                    p, served, st = self.step(cur, h, w, sf)
                    p_own0 = self.step(cur, h, w, 0)[0]
                    p_excl = self.step(cur, 0, w, 0)[0]
                    pcf, scf, cf = self.step(s.cf, h, w, 0)
                    G0 = s.Gq + (w if s.Gq + w <= self.K else 0)
                    sq_served = w if s.Gq + w <= self.K else 0
                    fl = set(s.flags)
                    if p - p_own0 > sf:
                        fl.add("RecyclerNeverGains")
                    if p_excl > 0:
                        fl.add("PayRequiresInclusion")
                    if p < min(h + sf, self.kfb0):
                        fl.add("BaseGuaranteed")
                    if sf == 0 and p < pcf:
                        fl.add("OthersNeverLose")
                    if served < sq_served:
                        fl.add("WithdrawalsAsInStatusQuo")
                    st = self.roll(st, s.j)
                    cf = self.roll(cf, s.j)
                    Gq = 0 if (s.j + 1) % self.Wn == 0 else G0
                    yield (f"Block {s.j}: honest income {h}, withdrawal {w}, own {sf}: paid {p}, withdrawal served {served}",
                           FO(s.j + 1, st[0], st[1], Gq, st[2], st[3], cf, frozenset(fl)))


ALL = {"RecyclerNeverGains", "PayRequiresInclusion", "BaseGuaranteed", "OthersNeverLose", "WithdrawalsAsInStatusQuo"}
CONFIGS = [
    dict(name="fee options/(iv) 0.4.1 status quo: every incentive property holds",
         model=lambda: FeeOptions("opt/block", mode="block"), expect=set()),
    dict(name="fee options/(i) smoothing to later miners: a miner is paid for including nothing",
         model=lambda: FeeOptions("opt/smooth", mode="smooth"), expect={"PayRequiresInclusion"}),
    dict(name="fee options/(i') smoothing paid only beside own income: a recycler drains the deferred balance",
         model=lambda: FeeOptions("opt/smoothprop", mode="smoothprop", HMAX=3),
         expect={"RecyclerNeverGains", "OthersNeverLose"}),
    dict(name="fee options/(v) excess against the gross cap: base kept, miners never contend, withdrawals displaced",
         model=lambda: FeeOptions("opt/gcap", mode="gcap"), expect={"WithdrawalsAsInStatusQuo"}),
    dict(name="fee options/(vi) a fixed share of K moved to fees: withdrawals cut, no contention",
         model=lambda: FeeOptions("opt/rebalance", mode="rebalance"), expect={"WithdrawalsAsInStatusQuo"}),
    dict(name="fee options/(iii) budget scaled by the previous window's fee income: honest side clean (the cost is the forger's ramp)",
         model=lambda: FeeOptions("opt/scaled", mode="scaled", WN=3), expect=set()),
]


# ---- the provisional values (informative numbers for docs/fee-budget-options.md) ---------
C0, WIN, KP = 2_100_000_000_000, 1152, 125
FEE_INCOME = 98_000            # a bundled transfer at BASE_FEE, after the 2 % reserve share
FULL = 4_345                   # bundled transfers in a full block (§16.2)


def table(cap=C0, permille=250, phi=0):
    """Per-block miner fee income at 10 %, 50 %, 100 % fill: (paid, share of what the block carries)."""
    K = cap * KP // 1000
    Kf = K * permille // 1000
    kfb = Kf // WIN
    af = K * phi // 1000 // WIN
    out = {}
    for fill in (10, 50, 100):
        x = FULL * fill * FEE_INCOME // 100
        p = min(x, kfb + af)
        out[fill] = (p, p / x)
    return K, Kf, kfb, af, out


def functional_checks():
    K, Kf, kfb, af, t = table()
    ok = kfb == 56_966_145 and abs(t[100][1] - 0.1338) < 0.001
    yield ("fee options: the 0.4.1 table at RATCHET_C0 (kf 56,966,145; a full block paid 13.4 %)", ok,
           f"K={K} Kf={Kf} kf={kfb} pay by fill {t}")
    # the permille that pays a full block in full at C0: 1000 * WIN * x_full / K
    x_full = FULL * FEE_INCOME
    need = -(-1000 * WIN * x_full // K)
    yield ("fee options (ii): the permille that pays a full block at BASE_FEE in full at RATCHET_C0", need == 1869,
           f"{need} (forger's rate {1 + need / 1000:.3f} K a window)")
