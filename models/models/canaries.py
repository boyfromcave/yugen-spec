"""Canaries of spec 0.3: canary root (§13.2), single-system canaries A and B (§13.2.1, canary
pause), recursion canaries RA and RB (§13.2.2, bundle-only halt §13.3.11), bounty claims
(§13.3.4), pause (§13.3.7) and frozen mode (§13.3.8).

The adversary's capability is fixed in the initial state: any subset of
  leafA, leafB   system A's (B's) leaf layer: its leaf circuit or its proof system
  recA, recB     system A's (B's) recursion layer: its bundle circuit or in-circuit verifier
(a break of a proof system itself is leafX and recX together). Every subset is an initial state.

Acceptance of a claim (node rules): canary root needs a false statement proven in both systems
(leafA and leafB); a system X claim needs one proven in X alone (leafX); a recursion X claim
needs a false bundle statement accepted by X's bundle verifier (recX: the canary leaf breaks
PC-2, which the bundle circuit enforces itself, so no leaf proof helps). Each fires at most once
and none is valid in frozen mode; all are valid while paused. What an honest prover could try
and why it is not accepted is the predicate above, case by case:
  two dummy spends    C3 and C7 make the statement false (vb_out >= V_c with vb_in = 0), so a
                      proof of it is a forgery in that system;
  a replayed claim    "no claim of that system was accepted before" (root: the bounty output is
                      spent and the pool is frozen);
  another system's    the slot's verifier is that system's own; a proof made in A verifies in
  slot                B's slot only if B is broken too, which is B's own claim;
  another mode        PC-1 (P8 is the consensus mode) and, for recursion claims, the key of the
                      consensus mode.
Forgeries the adversary can then commit (when not frozen and not paused):
  forged leaf transfer   needs leafA and leafB
  forged bundle          needs, per system X, recX or leafX (honest recursion over a forged leaf
                         proof), and no bundle-only halt
The property checked: no forgery is accepted once the canaries already fired show the
capability it uses (leaf forgery: root, or A and B; bundle forgery: root, or A or RA together
with B or RB). The canaries exist to stop exactly that.

Rules:
  pair="pause"   a single-system claim pauses, whatever was fired before (spec 0.3 §13.2.1)
  pair="freeze"  a single-system claim while the other system's claim stands puts the pool in
                 frozen mode at that transaction (the fix)
"""

from typing import NamedTuple
from itertools import combinations

CAPS = ("leafA", "leafB", "recA", "recB")


class CS(NamedTuple):
    h: int
    broken: frozenset
    fired: frozenset
    pend: int           # pause end: paused at h when h < pend
    cool: int
    halt: bool
    frozen: bool
    bclaims: tuple      # canaries with a recorded bounty claim, in firing order
    paid: bool          # recorded bounty claims paid
    forged: bool
    bad: bool           # a forgery accepted after the canaries had shown its capability
    early_pay: bool     # a bounty claim paid outside a frozen-mode settlement


class Canaries:
    def __init__(self, name, *, pair="freeze", P=2, C=2, horizon=6):
        self.name, self.pair, self.P, self.C, self.H = name, pair, P, C, horizon
        self.invariants = [
            ("NoForgeryOnceCanariesShowIt", lambda s: not s.bad),
            ("NoCanaryWithoutItsBreak", lambda s: all(self.can(s.broken, x) for x in s.fired)),
            ("BountyClaimPaidOnlyInSettlement", lambda s: not s.early_pay),
        ]
        self.goals = [("PauseNeverLocksThePool", lambda s: s.frozen or s.h >= s.pend)]

    def init(self):
        for n in range(len(CAPS) + 1):
            for b in combinations(CAPS, n):
                yield CS(0, frozenset(b), frozenset(), 0, 0, False, False, (), False, False, False, False)

    @staticmethod
    def can(broken, x):
        return {"root": {"leafA", "leafB"} <= broken, "A": "leafA" in broken,
                "B": "leafB" in broken, "RA": "recA" in broken, "RB": "recB" in broken}[x]

    def show(self, s):
        return (f"h={s.h} broken={sorted(s.broken)} fired={sorted(s.fired)} paused_until={s.pend} "
                f"halt={s.halt} frozen={s.frozen} bounty_claims={list(s.bclaims)} paid={s.paid} "
                f"forged={s.forged}")

    def next(self, s):
        h = s.h
        n = s._replace(h=h + 1)
        if h < self.H or h < s.pend:   # past the horizon, blocks only let a pause run out
            yield ("empty block", n)
        if h >= self.H:
            return
        paused = h < s.pend
        if not s.frozen:
            for x in ("root", "A", "B", "RA", "RB"):
                if x in s.fired or not self.can(s.broken, x):
                    continue
                t = n._replace(fired=s.fired | {x}, bclaims=s.bclaims + (x,))
                if x == "root":
                    t = t._replace(frozen=True)
                elif x in ("A", "B"):
                    other = "B" if x == "A" else "A"
                    if self.pair == "freeze" and other in s.fired:
                        t = t._replace(frozen=True)
                    else:
                        pend = max(s.pend, h + self.P + 1)
                        t = t._replace(pend=pend, cool=pend + self.C)
                else:
                    t = t._replace(halt=True)
                yield (f"canary {x} claim accepted", t)
            if not paused:
                lev = s.fired & {"root"} or {"A", "B"} <= s.fired
                if {"leafA", "leafB"} <= s.broken:
                    yield ("FORGED leaf transfer applied",
                           n._replace(forged=True, bad=s.bad or bool(lev)))
                bev = "root" in s.fired or (s.fired & {"A", "RA"} and s.fired & {"B", "RB"})
                if not s.halt and all(f"rec{x}" in s.broken or f"leaf{x}" in s.broken for x in "AB"):
                    yield ("FORGED bundle applied", n._replace(forged=True, bad=s.bad or bool(bev)))
        elif s.bclaims and not s.paid:
            yield ("frozen-mode settlement pays the bounty claims", n._replace(paid=True))


CONFIGS = [
    dict(name="canaries/spec 0.3: A and B claims only pause (K-1)",
         model=lambda: Canaries("canaries/spec", pair="pause"),
         expect={"NoForgeryOnceCanariesShowIt"}),
    dict(name="canaries/fixed: the second single-system claim freezes",
         model=lambda: Canaries("canaries/fixed", pair="freeze"),
         expect=set()),
]
