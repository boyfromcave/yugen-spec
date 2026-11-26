"""Incentive: R-15's argument "firing a canary at once pays a forger more than a quiet theft"
under spec 0.3 §13.3.4 (bounties) and §13.3.9 (settlement), against the outflow rules.

A forger who has broken both systems acts once per outflow window: it steals (the window's
immediate budget Ks at once; the maturing rest K - Ks spendable one window later, since
EXIT_MATURITY = OUTFLOW_WINDOW), waits, or fires the canary root (frozen mode; its unmatured
outputs are voided). Someone else may detect the forgery and freeze the pool at the start of
any window (then the forger keeps what it spent and is paid no bounty); by window N it has.
U, the value of notes nobody claims in the settlement, is either 0 or U1 (initial states).

Payoff of firing after taking T (spec 0.3): now = O (the bounty output, at once, never netted)
plus the deferred part Bc = E - O, paid in the settlement from what is left after every claim
and net of the over-claim: min(max(0, Bc - max(0, T - U)), max(0, U - T)).
Payoff with the fix: the whole bounty Ob is paid in the settlement from an output outside the
pool, net of LAMBDA times what the forger took: T + max(0, Ob - LAMBDA * T).
Checked: no strategy pays more than firing at once in the first window.
"""

from typing import NamedTuple


class IN(NamedTuple):
    w: int
    U: int
    T: int        # spent by the forger outside the pool
    mat: int      # maturing, spendable next window
    done: bool
    pay: int      # final payoff


class Incentive:
    def __init__(self, name, *, rule="fix", Ks=5, K=20, O=8, E=16, Ob=45, lam=2, N=3, U1=8):
        self.name, self.rule = name, rule
        self.Ks, self.K, self.O, self.E, self.Ob, self.lam, self.N, self.U1 = Ks, K, O, E, Ob, lam, N, U1
        self.invariants = [("FiringAtOnceIsBest", lambda s: not s.done or s.pay <= self.fire_pay(0, s.U))]

    def fire_pay(self, T, U):
        if self.rule == "spec":
            Bc = self.E - self.O
            return T + self.O + min(max(0, Bc - max(0, T - U)), max(0, U - T))
        return T + max(0, self.Ob - self.lam * T)

    def init(self):
        for U in (0, self.U1):
            yield IN(0, U, 0, 0, False, 0)

    def show(self, s):
        return f"window={s.w} unclaimed={s.U} taken={s.T} maturing={s.mat} done={s.done} payoff={s.pay} (fire at once: {self.fire_pay(0, s.U)})"

    def next(self, s):
        if s.done:
            return
        T = s.T + s.mat                       # what matured at this window's start
        b = s._replace(T=T, mat=0)
        yield ("someone else freezes the pool (forger keeps what it spent)", s._replace(done=True, pay=s.T, mat=0))
        if s.w >= self.N:
            return
        yield ("forger fires the canary root", b._replace(done=True, pay=self.fire_pay(T, s.U)))
        yield ("forger steals: Ks now, K - Ks maturing", b._replace(w=s.w + 1, T=T + self.Ks, mat=self.K - self.Ks))
        yield ("forger waits", b._replace(w=s.w + 1))


CONFIGS = [
    dict(name="incentive/spec 0.3: steal one window, then fire (R-15, I-1)",
         model=lambda: Incentive("incentive/spec", rule="spec"), expect={"FiringAtOnceIsBest"}),
    dict(name="incentive/fix with an undersized bounty Ob < Q(N) (I-1 relation)",
         model=lambda: Incentive("incentive/undersized", rule="fix", Ob=16), expect={"FiringAtOnceIsBest"}),
    dict(name="incentive/fixed: netted settlement bounty, Ob >= Q(N), lambda = 2",
         model=lambda: Incentive("incentive/fixed", rule="fix"), expect=set()),
]


def Q(n, Ks, K, m=1):
    """Most a forger takes in n windows before a freeze: Ks per window, K - Ks per window whose
    maturity ended (m windows of maturity)."""
    return n * Ks + max(0, n - m) * (K - Ks)


def functional_checks():
    C0 = 2_100_000_000_000
    K = C0 * 125 // 1000
    Ks = K * 250 // 1000
    O = C0 // 20
    out = []
    n_ok = max(n for n in range(0, 100) if Q(n, Ks, K) <= O)
    out.append(("incentive/at spec values (cap = C0): windows of quiet theft the root bounty output covers",
                n_ok == 1, f"Q(1) = {Q(1, Ks, K)} <= CANARY_ROOT_BOUNTY {O} < Q(2) = {Q(2, Ks, K)}; "
                f"Q(30) = {Q(30, Ks, K)} = {Q(30, Ks, K) / C0:.2f} C0"))
    E_max = (64 * C0) * 100 // 1000          # entitlement with a full pool at RATCHET_CMAX
    out.append(("incentive/30 windows of Ks against the largest entitlement (the spec's own R-15 claim)",
                30 * (64 * C0 * 125 // 1000 * 250 // 1000) > E_max,
                f"30 Ks = {30 * (64 * C0 * 125 // 1000 * 250 // 1000)} > E = {E_max}: fails at every cap, "
                f"since 30 * 125 * 250 / 10^6 = 0.9375 > 100 / 1000"))
    return out
