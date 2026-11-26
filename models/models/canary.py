"""Canary: the two canaries and nullifier injection (plan §4, §9; review R-1, R-2, R-14).

Actors: anyone with honest proofs (no break), and, when `broken`, a forger.

Honest-proof actions:
  dummy-nf(canary)   a transfer whose dummy spend emits the funded canary note's nullifier.
                     The canary's nk is published and its rho and cm are on chain, so with one
                     nullifier domain a dummy can compute it (R-1 attack 1).
  all-dummy(root*)   a transfer with two dummy spends against the canary root. Dummies skip
                     the tree check, so the proof verifies against any anchor (R-2).
Forger actions:
  forged(root*)      a forged membership proof against root*, as a withdrawal of value >= Vc.
  forged(canary)     a forged spend of the funded canary note.

Rules: plan (as written) or fixed (review R-1: dummy nullifiers in their own domain; R-2: a
root* claim is valid only as a withdrawal of value >= Vc, and dummies are forced to v = 0; the
node pays the bounty without debiting the pool; R-14: the canary note may be spent only as a
transparent withdrawal of at least its value, exempt from maturity and voiding).
"""

from typing import NamedTuple


class CN(NamedTuple):
    steps: int
    frozen: str        # "" | "root" | "note"
    reward: str        # finder's reward for the funded canary: "" | "paid" | "lost"
    B: int             # pool balance
    honest_only: bool  # every action so far used honest proofs


class Canary:
    def __init__(self, name, *, broken=False, rules="plan", debit_root_claim=False, B0=10, Vc=1):
        self.name = name
        self.broken, self.rules, self.debit = broken, rules, debit_root_claim
        self.B0, self.Vc = B0, Vc
        self.invariants = [
            ("NoFreezeWithoutABrokenProof", lambda s: not s.frozen or not s.honest_only),
            ("CanaryFinderIsPaid", lambda s: s.frozen != "note" or s.reward == "paid"),
            ("CanaryClaimDoesNotDebitPool", lambda s: s.B == self.B0),
        ]

    def init(self):
        yield CN(0, "", "", self.B0, True)

    def show(self, s):
        return f"frozen={s.frozen or '-'} finder-reward={s.reward or '-'} pool={s.B} honest-only={s.honest_only}"

    def next(self, s):
        if s.steps >= 2 or s.frozen:
            return
        fixed = self.rules == "fixed"
        n = s._replace(steps=s.steps + 1)
        # honest proofs
        if not fixed:
            yield ("dummy spend emits the canary note's nullifier (honest proof)",
                   n._replace(frozen="note", reward="lost"))
            yield ("all-dummy transfer against root* (honest proof)", n._replace(frozen="root"))
        if self.broken:
            B = s.B - (self.Vc if self.debit else 0)
            yield ("forged membership against root*, withdrawal of Vc",
                   n._replace(frozen="root", B=B, honest_only=False))
            # the finder's output: plan: a pool note created after the cut-off (cannot exit)
            # or a maturing withdrawal voided by the freeze it causes; fixed: transparent,
            # exempt from maturity and voiding.
            for out in (("note",) if fixed else ("pool note", "large withdrawal")):
                reward = "paid" if fixed else "lost"
                yield (f"forged spend of the funded canary note, output as {out}",
                       n._replace(frozen="note", reward=reward, honest_only=False))
        yield ("ordinary block", n)


CONFIGS = [
    dict(name="canary/plan, no break: honest proofs fire both canaries (R-1, R-2)",
         model=lambda: Canary("canary/plan-no-break", broken=False, rules="plan"),
         expect={"NoFreezeWithoutABrokenProof", "CanaryFinderIsPaid"}),
    dict(name="canary/plan, forger: the finder of the funded canary is paid nothing (R-14)",
         model=lambda: Canary("canary/plan-forger", broken=True, rules="plan"),
         expect={"NoFreezeWithoutABrokenProof", "CanaryFinderIsPaid"}),
    dict(name="canary/review-fix, root* claim debited from the pool like a withdrawal (C-1)",
         model=lambda: Canary("canary/fix-debit", broken=True, rules="fixed", debit_root_claim=True),
         expect={"CanaryClaimDoesNotDebitPool"}),
    dict(name="canary/fixed, no break",
         model=lambda: Canary("canary/fixed-no-break", broken=False, rules="fixed"),
         expect=set()),
    dict(name="canary/fixed, forger",
         model=lambda: Canary("canary/fixed-forger", broken=True, rules="fixed"),
         expect=set()),
]
