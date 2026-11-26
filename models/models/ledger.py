"""Ledger: Theorem V' of yugen-spec 0.3.4 (statement-theorem.md, SPEC-127) as an invariant,
through normal mode, frozen-mode entry with voiding, frozen-mode exits and the settlement.

  Sigma S_h = B_h - X_h

S_h: the values of the unspent notes in the tree (the funded canary note included while
unspent); X_h: the exits accepted (nullifier added, claim opened) but not released, and in
frozen mode, until the settlement pays, also every frozen-mode claim that is not a note
(voided outputs, voided queue entries, exit claims released in frozen mode). B: the turnstile
of §13.3.2, B = CANARY_VALUE at activation.

Events (all of §13.3.2's list, with fees, §13.3.3, and the outflow classes of §13.3.5):
  deposit d       transparent value d enters as a note of d - fee; B += d - fee
  transfer        a note x is spent: output note x - vb_out - fee, a withdrawal vb_out
                  (immediate, maturing or queued by G, I, K, Ks, tau); B -= vb_out + fee
  fee             every transfer's fee: floor(fee rp / 1000) to the canary reserve Rc, the rest
                  a coinbase output that matures like a withdrawal and is voided like one
  fund spend      the funded note is spent (SPEC-107): vb_out = BAC exactly, exempt (paid at
                  once, never voided), output note Vc - BAC - fee; frozen at that transaction
  exit            a note's hash-only exit is revealed: the note leaves S, its claim enters X
  release         normal mode: the claim leaves X, B is debited, and it is a withdrawal
                  (§13.3.2, SPEC-100); frozen mode: it becomes a frozen-mode claim (X8), still in X
  next block      maturity, window reset, queue service (G += a; outputs then mature)
  freeze          voids every unmatured output and the queue: B += each amount, each a claim
  forged wd a     a forged transfer withdraws a (no note spent): B -= a; `forged` += a
  forged note F   a forged note of F is appended: `forged` += F
  settle          frozen: every claimable note is exited, every held claim released, then one
                  bucket is paid (pro rata if short)

Properties:
  TheoremVPrime          no forgery and settlement not started  =>  Sigma S = B - X
  ForgeryIsTheGap        settlement not started  =>  Sigma S + X - B = forged (the over-claim the
                         settlement measures is exactly the forged value)
  OverClaimIsForged      at the settlement, SPEC-131's O = max(0, V + CANARY_VALUE u - B_f)
                         equals the forged value (V: every claim; the funded note unclaimable)
  ClaimsAtMostFace       no claim paid above face value
  SolventPaysInFull      no forgery  =>  every claim paid in full
  Conservation           transparent + B + Rc + maturing + queued (+ settled payouts) constant
"""

from typing import NamedTuple


class LS(NamedTuple):
    h: int
    n: int
    notes: tuple      # sorted values of the unspent ordinary notes
    cn: bool          # the funded canary note is unspent
    B: int
    held: tuple       # sorted exit claims accepted, not released
    fcl: tuple        # sorted frozen-mode claims that are not notes
    pend: tuple       # sorted (left, amount): maturing outputs (withdrawals, released claims, fees)
    queue: tuple      # queued withdrawal amounts, FIFO
    G: int
    I: int
    Rc: int
    out: int          # transparent value
    frozen: bool
    forged: int
    paid: bool        # the settlement has paid
    over: int         # at the settlement: max(0, V + Vc u - B_f) - forged (0 when they agree)
    short: int        # at the settlement: face value claimed but not paid
    above: bool       # some claim paid above face


class Ledger:
    def __init__(self, name, *, Vc=2, BAC=1, W0=3, cap=8, K=2, Ks=1, tau=1, Wn=2, M=1,
                 fees=(0, 2), rp=500, H=3, TPB=2, forge=True, fund=True, spec131=True,
                 deps=(1, 2), wds=(0, 1, 2)):
        self.name = name
        self.Vc, self.BAC, self.W0, self.cap = Vc, BAC, W0, cap
        self.K, self.Ks, self.tau, self.Wn, self.M = K, Ks, tau, Wn, M
        self.fees, self.rp, self.H, self.TPB = fees, rp, H, TPB
        self.forge, self.fund, self.spec131 = forge, fund, spec131
        self.deps, self.wds = deps, wds
        self.invariants = [
            ("TheoremVPrime", lambda s: s.paid or s.forged > 0 or self.S(s) == s.B - self.X(s)),
            ("ForgeryIsTheGap", lambda s: s.paid or self.S(s) + self.X(s) - s.B == s.forged),
            ("OverClaimIsForged", lambda s: not s.paid or s.over == 0),
            ("ClaimsAtMostFace", lambda s: not s.above),
            ("SolventPaysInFull", lambda s: not s.paid or s.forged > 0 or s.short == 0),
            ("Conservation", lambda s: s.out + s.B + s.Rc + sum(a for _, a in s.pend)
             + sum(s.queue) == W0 + Vc),
            ("BalanceNonNegative", lambda s: s.B >= 0),
        ]

    def S(self, s):
        return sum(s.notes) + (self.Vc if s.cn else 0)

    def X(self, s):
        return sum(s.held) + (sum(s.fcl) if s.frozen else 0)

    def init(self):
        # activation: the funded note cm* appended, B = CANARY_VALUE (SPEC-127)
        yield LS(0, 0, (), True, self.Vc, (), (), (), (), 0, 0, 0, self.W0, False, 0, False, 0, 0,
                 False)

    def show(self, s):
        return (f"h={s.h} notes={list(s.notes)} canary_unspent={s.cn} B={s.B} held={list(s.held)} "
                f"frozen_claims={list(s.fcl)} maturing={list(s.pend)} queue={list(s.queue)} "
                f"G={s.G} I={s.I} Rc={s.Rc} out={s.out} frozen={s.frozen} forged={s.forged} "
                f"paid={s.paid} sumS={self.S(s)} X={self.X(s)}")

    # ---- helpers ----------------------------------------------------------------
    @staticmethod
    def add(t, x):
        return tuple(sorted(t + (x,)))

    @staticmethod
    def rem(t, x):
        lst = list(t)
        lst.remove(x)
        return tuple(lst)

    def withdraw(self, s, a):
        """§13.3.5 classes for a withdrawal of a <= K (B already debited)."""
        if a == 0:
            return s
        if s.G + a > self.K:
            return s._replace(queue=s.queue + (a,))
        if a <= self.tau and s.I + a <= self.Ks:
            return s._replace(G=s.G + a, I=s.I + a, out=s.out + a)
        return s._replace(G=s.G + a, pend=self.add(s.pend, (self.M, a)))

    def pay_fee(self, s, fee):
        share = fee * self.rp // 1000
        s = s._replace(Rc=s.Rc + share)
        return s._replace(pend=self.add(s.pend, (self.M, fee - share))) if fee - share else s

    def freeze(self, s):
        voided = tuple(a for _, a in s.pend) + s.queue
        return s._replace(frozen=True, pend=(), queue=(), B=s.B + sum(voided),
                          fcl=tuple(sorted(s.fcl + voided)))

    # ---- transitions --------------------------------------------------------------
    def next(self, s):
        if s.paid:
            return
        if s.frozen:
            yield from self.frozen_moves(s)
            return
        if s.h + 1 < self.H:
            yield ("next block", self.new_block(s))
        if s.n >= self.TPB:
            return
        for lab, t in self.txs(s):
            yield lab, t._replace(n=s.n + 1)

    def new_block(self, s):
        h = s.h + 1
        G, I = (0, 0) if h // self.Wn != s.h // self.Wn else (s.G, s.I)
        pend, out = [], s.out
        for left, a in s.pend:
            if left - 1 <= 0:
                out += a
            else:
                pend.append((left - 1, a))
        q = list(s.queue)
        while q and G + q[0] <= self.K:     # service: counts to G, outputs then mature
            a = q.pop(0)
            G += a
            pend.append((self.M, a))
        return s._replace(h=h, n=0, G=G, I=I, pend=tuple(sorted(pend)), queue=tuple(q), out=out)

    def txs(self, s):
        for d in self.deps:
            for fee in self.fees:
                if d <= s.out and d > fee and s.B + d - fee <= self.cap:
                    t = s._replace(out=s.out - d, B=s.B + d - fee, notes=self.add(s.notes, d - fee))
                    yield (f"deposit {d}, fee {fee}", self.pay_fee(t, fee))
        for x in sorted(set(s.notes)):
            for a in self.wds:
                for fee in self.fees:
                    w = x - a - fee
                    if w < 0 or a > self.K or s.B < a + fee:
                        continue
                    t = s._replace(notes=self.rem(s.notes, x), B=s.B - a - fee)
                    if w:
                        t = t._replace(notes=self.add(t.notes, w))
                    t = self.pay_fee(self.withdraw(t, a), fee)
                    yield (f"transfer: spend {x}, withdraw {a}, fee {fee}, output note {w}", t)
            yield (f"exit of a note of {x} revealed", s._replace(notes=self.rem(s.notes, x),
                                                                held=self.add(s.held, x)))
        for x in sorted(set(s.held)):
            if x <= self.K and s.B >= x:
                t = s._replace(held=self.rem(s.held, x), B=s.B - x)
                yield (f"exit claim of {x} released (a withdrawal)", self.withdraw(t, x))
        if self.fund and s.cn:
            for fee in self.fees:
                w = self.Vc - self.BAC - fee
                if w < 0 or s.B < self.BAC + fee:    # B never below zero (§13.3.2)
                    continue
                t = s._replace(cn=False, B=s.B - self.BAC - fee, out=s.out + self.BAC)
                if w:
                    t = t._replace(notes=self.add(t.notes, w))
                t = self.pay_fee(t, fee)
                yield (f"funded note spent: exempt withdrawal {self.BAC}, fee {fee}, output {w}; FROZEN",
                       self.freeze(t))
        if self.forge:
            for a in (1, 2):
                if a <= self.K and s.B >= a:
                    yield (f"forged transfer withdraws {a}",
                           self.withdraw(s._replace(B=s.B - a, forged=s.forged + a), a))
            yield ("forged note of 2 appended", s._replace(notes=self.add(s.notes, 2),
                                                            forged=s.forged + 2))
        yield ("frozen mode entered (canary or release)", self.freeze(s))

    def frozen_moves(self, s):
        for x in sorted(set(s.notes)):
            yield (f"frozen: exit of a note of {x} revealed",
                   s._replace(notes=self.rem(s.notes, x), held=self.add(s.held, x)))
        for x in sorted(set(s.held)):
            yield (f"frozen: exit claim of {x} released (a frozen-mode claim)",
                   s._replace(held=self.rem(s.held, x), fcl=self.add(s.fcl, x)))
        yield ("settlement pays", self.settle(s))

    def settle(self, s):
        claims = list(s.notes) + list(s.held) + list(s.fcl)   # every claimable value
        V = sum(claims)
        Bf = s.B
        u = 1 if s.cn else 0
        O = max(0, V + (self.Vc * u if self.spec131 else 0) - Bf)
        if V <= Bf:
            pays = claims
        else:
            pays = [c * Bf // V for c in claims]
        above = any(p > c for p, c in zip(pays, claims))
        return s._replace(paid=True, B=Bf - sum(pays), out=s.out + sum(pays),
                          notes=(), held=(), fcl=(), over=O - s.forged,
                          short=V - sum(pays), above=above)


CONFIGS = [
    dict(name="ledger/0.3.4: Theorem V' through deposits, transfers with fees, exits, queue, fund spend, freeze, voiding, settlement; forgery",
         model=lambda: Ledger("ledger/0.3.4", H=4, W0=4), expect=set()),
    dict(name="ledger/0.3.4 without SPEC-131's term: O at the settlement falls short of the forged value",
         model=lambda: Ledger("ledger/no131", spec131=False, H=2, fees=(0,), deps=(1,)),
         expect={"OverClaimIsForged"}),
]
