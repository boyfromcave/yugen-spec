"""Horizon: the bounty incentive (SQ-47, finding I-1) over several outflow windows, under the
settlement of spec 0.3.2 §13.3.9 (SPEC-105) and the outflow rules of §13.3.5.

A forger has broken both proof systems at block 0. The pool holds B0 of honest value (the
value cap c, full). Per block the forger may withdraw its immediate budget (Ks - I, at once)
and the rest of the window's gross cap (K - G, maturing for M blocks, then spent at the start
of the block it matures in), fire the canary root, or wait. Someone else may freeze the pool
before any of the forger's transactions or between them, in any block (the forger then keeps
what it has spent; its voided outputs become its claims). L of the honest value is never
claimed in the settlement.

The immediate amount is 1, 2, half the budget left or all of it (so that small thefts, which
the netting rules treat differently, are reachable); the maturing amount is all of K - G.

Firing after spending T with P maturing (voided, credited back to B, so B_f = B0 - T):
  E   = max(Bmin, B * share / 1000), B the pool before the firing transaction (B0 - T - P)
  now = BAC from the root bounty output; A = (Ro - now) + free(Rc) + R (§13.3.9 sources)
  O   = max(0, V - B_f), V = honest claims (B0 - L) + the forger's voided claims if it claims
  spec 0.3.1 (net="spec"):  deferred = min(max(0, (E - now) - lambda O), A)
  fix (net="fix"):          deferred = max(0, min(E - now, A) - lambda O)   (finding I-2)
  payoff = T + now + what its voided claims are paid + deferred
Quiet theft caught at any point: payoff = T + what its voided claims are paid (honest claims
are senior to them: created before the break).

Property: no strategy pays more than firing at once in block 0 (FiringAtOnceIsBest), for every
detection time up to the horizon. `region()` gives the closed form the model is compared with.
"""

from typing import NamedTuple


class HZ(NamedTuple):
    t: int
    acted: int         # bits: 1 immediate taken this block, 2 maturing taken this block
    T: int
    pend: tuple        # (ready block, amount)
    G: int
    I: int
    B: int
    done: bool
    pay: int


class Horizon:
    def __init__(self, name, *, net="fix", cap=1000, kp=125, ip=250, sf=100, Bmin=50, now=1,
                 Ro=50, Rcf=96, lam=2, W=1, M=1, horizon=4, L=0, pool=None, Vc=0, ufix=True,
                 fund=False):
        self.name, self.net = name, net
        self.B0 = cap if pool is None else pool
        self.K = cap * kp // 1000
        self.Ks = self.K * ip // 1000
        self.sf, self.Bmin, self.now, self.Ro, self.Rcf, self.lam = sf, Bmin, now, Ro, Rcf, lam
        self.W, self.M, self.H, self.L = W, M, horizon, L
        self.Vc, self.ufix, self.fund = Vc, ufix, fund
        self.P0 = max(self.at_once())
        self.invariants = [("FiringAtOnceIsBest", lambda s: not s.done or s.pay <= self.P0)]

    def at_once(self):
        """Every way of firing in block 0 before any theft: the canary root, and with fund=True
        the funded-note spend (output note backed or empty, claimed or not)."""
        yield self.fire_pay(0, 0, self.B0, False)
        if self.fund and self.B0 >= self.now:
            for o in self.outs():
                for claim in (True, False):
                    yield self.fund_pay(0, 0, self.B0, claim, o)

    def outs(self):
        return sorted({self.Vc - self.now, 0}) if self.Vc >= self.now else [0]

    def settle(self, T, P, claim, fund=False, o=0):
        """Honest claims (senior: created before the break), then the forger's claims (its
        voided outputs and, after a funded-note spend, that spend's output note o, all in the
        junior bucket); returns (paid to the forger's claims, R, O). B0 holds Vc, the funded
        note's value (SPEC-127); nobody claims it while the note is unspent. O is SPEC-131's
        max(0, V + Vc u - B_f) with ufix, else 0.3.4's draft max(0, V - B_f)."""
        Bf = self.B0 - T - (self.now if fund else 0)
        honest = self.B0 - self.Vc - self.L
        hp = min(honest, Bf)
        fc = (P + o) if claim else 0
        fp = min(fc, Bf - hp)
        V = honest + fc
        u = 0 if fund else 1
        return fp, Bf - hp - fp, max(0, V + (self.Vc * u if self.ufix else 0) - Bf)

    def deferred(self, Bc, A, O):
        if self.net == "spec":
            return min(max(0, Bc - self.lam * O), A)
        return max(0, min(Bc, A) - self.lam * O)

    def fire_pay(self, T, P, B, claim):
        E = max(self.Bmin, B * self.sf // 1000)
        now = min(self.now, E)
        fp, R, O = self.settle(T, P, claim)
        A = (self.Ro - now) + self.Rcf + R
        return T + now + fp + self.deferred(E - now, A, O)

    def fund_pay(self, T, P, B, claim, o):
        """The forger spends the funded note: exempt withdrawal `now` from the pool (SPEC-107),
        output note o, frozen at that transaction; the root output is untouched (a source)."""
        E = max(self.Bmin, B * self.sf // 1000)
        fp, R, O = self.settle(T, P, claim, True, o)
        A = self.Ro + self.Rcf + R
        return T + self.now + fp + self.deferred(E - self.now, A, O)

    def init(self):
        yield HZ(0, 0, 0, (), 0, 0, self.B0, False, 0)

    def show(self, s):
        return (f"block={s.t} window={s.t // self.W} spent={s.T} maturing={list(s.pend)} G={s.G} "
                f"I={s.I} pool={s.B} done={s.done} payoff={s.pay} (fire at once: {self.P0})")

    def next(self, s):
        if s.done:
            return
        P = sum(a for _, a in s.pend)
        for claim in (True, False):
            fp, _, _ = self.settle(s.T, P, claim)
            yield (f"someone else freezes the pool (forger claims its voided outputs: {claim})",
                   s._replace(done=True, pay=s.T + fp))
            yield (f"forger fires the canary root (claims its voided outputs: {claim})",
                   s._replace(done=True, pay=self.fire_pay(s.T, P, s.B, claim)))
            if self.fund and s.B >= self.now:
                for o in self.outs():
                    yield (f"forger spends the funded note, output note {o} (claims: {claim})",
                           s._replace(done=True, pay=self.fund_pay(s.T, P, s.B, claim, o)))
        if not s.acted & 1:
            x = min(self.Ks - s.I, self.K - s.G, s.B)
            for a in sorted({v for v in (1, 2, x // 2, x) if 1 <= v <= x}):
                yield (f"forger withdraws {a} at once",
                       s._replace(acted=s.acted | 1, T=s.T + a, B=s.B - a, G=s.G + a, I=s.I + a))
        if not s.acted & 2:
            y = min(self.K - s.G, s.B)
            if y > 0:
                yield (f"forger withdraws {y}, maturing",
                       s._replace(acted=s.acted | 2, B=s.B - y, G=s.G + y,
                                  pend=tuple(sorted(s.pend + ((s.t + self.M, y),)))))
        if s.t + 1 < self.H:
            t = s.t + 1
            G, I = (0, 0) if t // self.W != s.t // self.W else (s.G, s.I)
            gain = sum(a for r, a in s.pend if r <= t)
            yield ("next block", s._replace(t=t, acted=0, T=s.T + gain, G=G, I=I,
                                            pend=tuple(p for p in s.pend if p[0] > t)))


def theft(t, K, Ks, W, M):
    """Most the forger has spent when the pool is frozen in block t (its transactions of block
    t before the freeze included): Ks per window touched by [0, t+1), K - Ks per window touched
    by [0, t - M + 1)."""
    def nw(x):
        return (x - 1) // W + 1 if x > 0 else 0
    return Ks * nw(t + 1) + (K - Ks) * nw(t - M + 1)


def region(*, net="fix", cap=1000, kp=125, ip=250, sf=100, Bmin=50, now=1, Ro=50, Rcf=96, lam=2,
           W=1, M=1, horizon=4, L=0, pool=None, Vc=0, ufix=True, fund=False):
    """The closed form the model is checked against. With
         K = cap kp / 1000, Ks = K ip / 1000, E0 = max(Bmin, B0 sf / 1000) with B0 the pool
         (pool, default the cap: a full pool; since spec 0.3.4 B0 includes the funded note's
         value Vc, SPEC-127),
         Bc0 = E0 - now (the deferred entitlement), A0 = (Ro - now) + free(Rc) (the sources
         outside the pool), Q = min(B0, Ks nw(H) + (K - Ks) nw(H - M)) (the most the forger
         has spent by the last block of the horizon, nw(x) = ceil(x / W) windows touched),
         Lr = L + Vc (left in the remainder R, a source, when the root fires with the funded
         note unspent), Lm = L, or L + Vc without SPEC-131's term (value that hides theft
         from O),
       firing the canary root at once is best over the horizon iff, with D = min(Bc0, A0 + Lr)
       (what firing at once pays beyond `now`):
         (R1) Q <= D                                  (no theft beats the bounty)
         (R2) Lm = 0 or Bc0 >= A0 + Lr                (unclaimed value hides theft from O
                                                       unless the sources already bind)
         (R3) lam >= 1, or Q <= Lm and Bc0 >= A0 + Lr (the over-claim must be netted)
         (R4) 0.3.1 netting only: Bc0 <= A0 + Lr or Q <= Lm   (finding I-2)
       With fund=True the forger may also spend the funded note (SPEC-107): at once it is paid
       `now`, its output note Vc - now in the settlement and min(E0 - now, Ro + free + L), so
       P0 = max(now + D, Vc + min(E0 - now, A0 + now + L)) and D* = P0 - now; then, for
       L = 0 and lam >= 1 (the case the grid checks with fund=True), firing at once is best iff
         (R1*) Q <= D*
       and, without SPEC-131's term, (R2*) Tm + now + min(E(B0 - Tm) - now, A0 + Lr - Tm) <= P0
       with Tm = min(Vc, Q): a theft hidden by the unspent note's value gains (1 - sigma) T
       over firing the root, which stays below spending the note at once except where
       BOUNTY_MIN binds (then E does not fall with the theft, and the gain is `now`).
       Grid points are chosen away from the few-unit rounding margins."""
    B0 = cap if pool is None else pool
    K = cap * kp // 1000
    Ks = K * ip // 1000
    E0 = max(Bmin, B0 * sf // 1000)
    nw = min(now, E0)
    Bc0 = E0 - nw
    A0 = Ro - nw + Rcf

    def nwin(x):
        return (x - 1) // W + 1 if x > 0 else 0
    Q = min(B0, Ks * nwin(horizon) + (K - Ks) * nwin(horizon - M))
    Lr = L + Vc
    Lm = L + (0 if ufix else Vc)
    binds = Bc0 >= A0 + Lr
    if fund:
        P0 = max(nw + min(Bc0, A0 + Lr), Vc + min(E0 - now, Ro + Rcf + L))
        ok = Q <= P0 - nw
        if not ufix:   # the root fired after a theft T <= Vc that the unspent note hides
            Tm = min(Vc, Q)
            ok = ok and Tm + nw + min(max(Bmin, (B0 - Tm) * sf // 1000) - nw, A0 + Lr - Tm) <= P0
        return ok
    ok = Q <= min(Bc0, A0 + Lr) and (Lm == 0 or binds)
    if lam < 1:
        ok = ok and Q <= Lm and binds
    if net == "spec":
        ok = ok and (Bc0 <= A0 + Lr or Q <= Lm)
    return ok


SPEC_AT_C0 = dict(cap=1000)           # cap = RATCHET_C0 = 1000 units (21,000 YEC)
SPEC_AT_2C0 = dict(cap=2000)          # cap = 2 x RATCHET_C0, one ratchet period later

CONFIGS = [
    # I-1 in several windows: two windows of quiet theft beat firing at once (spec values).
    dict(name="horizon/spec 0.3.1 at cap C0: two windows of quiet theft (I-1, outside the region)",
         model=lambda: Horizon("horizon/q2", net="spec", horizon=2), expect={"FiringAtOnceIsBest"}),
    # One window: inside the region at cap C0 (Q(1) = Ks <= E - now).
    dict(name="horizon/spec 0.3.1 at cap C0, one window (inside the region)",
         model=lambda: Horizon("horizon/q1", net="spec", horizon=1), expect=set()),
    # I-2: the sources hold less than E - now (cap 2 C0): steal-then-fire gains for free.
    dict(name="horizon/spec 0.3.1 at cap 2 C0, one window: netting before the source cap (I-2)",
         model=lambda: Horizon("horizon/i2", net="spec", cap=2000, horizon=1), expect={"FiringAtOnceIsBest"}),
    dict(name="horizon/I-2 fix at cap 2 C0, one window",
         model=lambda: Horizon("horizon/i2fix", net="fix", cap=2000, horizon=1), expect=set()),
    # Unclaimed honest value L hides theft from O (§13.3.4 item 1).
    dict(name="horizon/I-2 fix at cap C0, one window, unclaimed honest value L = 5",
         model=lambda: Horizon("horizon/L", net="fix", horizon=1, L=5), expect={"FiringAtOnceIsBest"}),
    # The entitlement is a share of the pool, the outflow cap a share of the value cap: with the
    # pool 20 % full and no floor the bounty is 20, and one window's immediate budget (31) beats it.
    dict(name="horizon/I-2 fix at cap C0, pool 20 % full, no floor: one window beats the share (I-3)",
         model=lambda: Horizon("horizon/pool", net="fix", horizon=1, pool=200, Bmin=0),
         expect={"FiringAtOnceIsBest"}),
    # A calibrated point: small outflow fractions, larger bounty share, 6 windows, window = 2
    # blocks, maturity 2 windows.
    dict(name="horizon/I-2 fix, calibrated: kp 20, ip 250, sf 150, 6 windows of 2 blocks, M = 4",
         model=lambda: Horizon("horizon/cal", net="fix", kp=20, sf=150, Ro=150, Rcf=200, W=2, M=4,
                               horizon=12), expect=set()),
]


# Spec 0.3.4 (SPEC-127: B = CANARY_VALUE at activation; SPEC-129 netting; SPEC-131 over-claim),
# amounts in YEC: RATCHET_C0 = 21,000, CANARY_VALUE 1,000, BOUNTY_AT_CLAIM 1, BOUNTY_MIN and the
# root output 1,050, the reserve's free part 2,100 - 4. A full pool holds the cap, the note's
# value included (honest deposits stop at cap - CANARY_VALUE, §13.3.6).
YEC = dict(cap=21000, pool=21000, Ro=1050, Rcf=2096, Bmin=1050, now=1, Vc=1000)
CONFIGS += [
    dict(name="horizon/0.3.4 without SPEC-131's term: root fired after a theft the unspent note hides (I-4)",
         model=lambda: Horizon("horizon/mask", ufix=False, horizon=1, **YEC), expect={"FiringAtOnceIsBest"}),
    dict(name="horizon/0.3.4 with SPEC-131, root only, cap C0 full, one window",
         model=lambda: Horizon("horizon/131", horizon=1, **YEC), expect=set()),
    dict(name="horizon/0.3.4 without SPEC-131's term, the forger may spend the funded note, cap C0 full",
         model=lambda: Horizon("horizon/mask-fund", ufix=False, fund=True, horizon=1, **YEC), expect=set()),
    dict(name="horizon/0.3.4 with SPEC-131, the forger may spend the funded note, cap C0 full",
         model=lambda: Horizon("horizon/131-fund", fund=True, horizon=1, **YEC), expect=set()),
    # Units of RATCHET_C0 / 1000: pool half full, BOUNTY_MIN binds, so the entitlement does not
    # fall with the theft; without SPEC-131's term a theft of exactly CANARY_VALUE then firing
    # the root beats even spending the funded note at once, by BOUNTY_AT_CLAIM.
    dict(name="horizon/0.3.4 without SPEC-131's term, funded note available, BOUNTY_MIN binds (I-4)",
         model=lambda: Horizon("horizon/mask-floor", ufix=False, fund=True, pool=500, W=2, M=4, horizon=4, Vc=48),
         expect={"FiringAtOnceIsBest"}),
    dict(name="horizon/0.3.4 with SPEC-131, funded note available, BOUNTY_MIN binds",
         model=lambda: Horizon("horizon/131-floor", fund=True, pool=500, W=2, M=4, horizon=4, Vc=48),
         expect=set()),
    # I-3's source limit with the note's value in the remainder: Ks <= A + CANARY_VALUE, so one
    # window holds up to about 6.32 C0 (4,145 / 0.03125 / 21,000), not 4.79 C0.
    dict(name="horizon/0.3.4 with SPEC-131, cap 6 C0 full, one window (inside: the remainder holds the note)",
         model=lambda: Horizon("horizon/6c0", horizon=1, **dict(YEC, cap=126000, pool=126000)), expect=set()),
    dict(name="horizon/0.3.4 with SPEC-131, cap 6.5 C0 full, one window (outside: Ks above A + CANARY_VALUE)",
         model=lambda: Horizon("horizon/6.5c0", horizon=1, **dict(YEC, cap=136500, pool=136500)),
         expect={"FiringAtOnceIsBest"}),
]


GRID = dict(net=("spec", "fix"), cap=(1000, 2000), pool=(1.0, 0.2), kp=(20, 125), ip=(250,),
            sf=(50, 100, 200), lam=(0, 1, 2), WM=((1, 1), (2, 4)), horizon=(1, 2, 4), L=(0, 5))


# Spec 0.3.4: the pool holds the funded note's value (Vc = 48 units, about CANARY_VALUE =
# 1,000 YEC in units of RATCHET_C0 / 1000 = 21 YEC), with and without SPEC-131's term, the
# forger able (fund=True) or not to spend the funded note itself. Netting as SPEC-129, lambda 2.
GRID_CANARY = dict(cap=(1000, 2000, 5000), pool=(1.0, 0.5, 0.2), kp=(20, 125), sf=(100, 150),
                   WM=((1, 1), (2, 4)), horizon=(1, 2, 4), L=(0, 5), ufix=(True, False),
                   fund=(False, True))


def points(grid=None):
    import itertools
    grid = grid or GRID
    keys = list(grid)
    for vals in itertools.product(*(grid[k] for k in keys)):
        p = dict(zip(keys, vals))
        p["W"], p["M"] = p.pop("WM")
        p["pool"] = int(p["cap"] * p["pool"])
        if grid is GRID_CANARY:
            if p["fund"] and p["L"]:
                continue
            p["Vc"] = 48
        yield p


def margin(*, cap=1000, pool=None, kp=125, ip=250, sf=100, Bmin=50, now=1, Ro=50, Rcf=96, W=1,
           M=1, horizon=4, L=0, Vc=0, ufix=True, fund=False, **_):
    """True where (R2*) holds or fails by at most `now`: whether the theft that attains it
    (exactly Tm) is reachable with the model's discrete withdrawal amounts decides there."""
    if not fund or ufix:
        return False
    B0 = cap if pool is None else pool
    K = cap * kp // 1000
    Ks = K * ip // 1000
    E0 = max(Bmin, B0 * sf // 1000)
    nw = min(now, E0)

    def nwin(x):
        return (x - 1) // W + 1 if x > 0 else 0
    Q = min(B0, Ks * nwin(horizon) + (K - Ks) * nwin(horizon - M))
    A0 = Ro - nw + Rcf
    P0 = max(nw + min(E0 - nw, A0 + L + Vc), Vc + min(E0 - now, Ro + Rcf + L))
    Tm = min(Vc, Q)
    lhs = Tm + nw + min(max(Bmin, (B0 - Tm) * sf // 1000) - nw, A0 + L + Vc - Tm)
    return abs(lhs - P0) <= nw and Q <= P0 - nw


def sweep(grid=None):
    """Every parameter point of the grid: the model's verdict against the closed form."""
    import mc
    rows = []
    for p in points(grid):
        r = mc.check(Horizon("sweep", **p))
        rows.append((p, not r.violations, region(**p), r.states))
    return rows


def functional_checks():
    out = []
    for label, grid in (("spec 0.3.1 to 0.3.3 grid", GRID), ("0.3.4 grid, canary value in B", GRID_CANARY)):
        rows = sweep(grid)
        bad = [(p, m, c) for p, m, c, _ in rows if m != c and not margin(**p)]
        edge = sum(1 for p, m, c, _ in rows if margin(**p))
        inside = sum(1 for _, m, _, _ in rows if m)
        out.append((f"horizon/sweep ({label}): the model's verdict equals the closed-form region at every grid point",
                    not bad, f"{len(rows)} points, {inside} inside the region, {edge} on the R2* margin "
                    f"(decided by reachability), {sum(st for *_, st in rows)} states in all; "
                    f"disagreements: {bad[:3]}"))
    return out
