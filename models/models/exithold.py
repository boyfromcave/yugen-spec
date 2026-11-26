"""ExitHold: the hash-only exit of spec 0.3 §13.1 once an address's tag is public, in frozen
mode (rule X4 and the late window of §13.3.9), and the recovery-branch guard (C11 with the
permanent exit registry: SPEC-28, SPEC-60, SPEC-63) across a switch to mode 1.

Alice's address d holds notes n1 and n2. Mallory paid n2 to Alice, so he knows its opening.
Alice's wallet, by its rules: commits n1 at height CT1, reveals it R blocks later (from that
block on rk_d, nk_d and the tag t are public, and Mallory acts first in every block he mines);
commits n2 at height c2 (a note she kept, or one received after the first exit) and reveals it
R blocks later. The pool is frozen; a claim released after the late window's end DL is not
paid. The consensus mode switches to mode 1 (recovery) at height HM. Both c2 and HM range over
every value in the initial states.

Mallory, one message per block, before Alice's:
  junk          a commit under the public tag (any xc), up to J of them
  refresh       a refresh of any pending commit, by its xc (valid only in the lead window)
  payer commit  a commit of n2 to his own payout script, under the tag
  payer reveal  its reveal (X2 to X7 decide)
  mode-1 spend  a transfer spending n2 through the recovery branch (needs rk_d, nk_d and the
                opening, all known to him): valid in mode 1 iff the tag is not in the registry
                root at its anchor (C11); anchors are the AW heights below the block
Hold rule at the end of each block (X8):
  hold="claim"     held while a pending commit with the claim's tag is earlier than the
                   claim's commit position (spec 0.3, SPEC-56)
  hold="registry"  held while a pending commit with the claim's tag is earlier than both the
                   claim's commit position and the address's registry position (the fix)
"""

from typing import NamedTuple

PA, PM = "pA", "pM"


class XH(NamedTuple):
    h: int
    c2: int
    hm: int
    pend: frozenset   # (ph, pi, who, expiry, refreshed)
    reg: tuple        # () or (ph, pi, payout)
    claim: tuple      # () or (ph, pi, payout, status) for n2; status "held" | "rel" | "void"
    arel: int         # height Alice's n2 claim was released, -1 if not
    mal: bool         # Mallory took n2 (released claim or mode-1 spend)
    nf2: bool         # n2's nullifier is in the set
    junk: int
    payer: bool


class ExitHold:
    def __init__(self, name, *, hold="registry", CT1=1, R=2, AW=2, WMAX=4, L=1, DL=8, J=2,
                 c2s=(2, 3, 4, 5, 6), hms=(0, 99), horizon=10):
        self.name, self.hold = name, hold
        self.CT1, self.R, self.AW, self.WMAX, self.L, self.DL, self.J = CT1, R, AW, WMAX, L, DL, J
        self.c2s, self.hms, self.H = c2s, hms, horizon
        self.invariants = [
            ("FormerPayerCannotTakeN2", lambda s: not s.mal),
            ("HonestN2PaidBeforeLateWindowEnds",
             lambda s: s.h <= self.DL + 1 or 0 <= s.arel <= self.DL),
        ]

    def init(self):
        for c2 in self.c2s:
            for hm in self.hms:
                yield XH(0, c2, hm, frozenset(), (), (), -1, False, False, 0, False)

    def show(self, s):
        p = ",".join(f"{w}@({a},{b})exp{e}{'r' if r else ''}" for (a, b, w, e, r) in sorted(s.pend))
        return (f"h={s.h} c2={s.c2} mode1_from={s.hm} pending[{p}] registry={s.reg} "
                f"n2_claim={s.claim} alice_released_at={s.arel} mallory_took_n2={s.mal}")

    # ---- messages ------------------------------------------------------------------
    def reveal(self, s, who, payout, g):
        """A reveal of n2 against the pending commit `who`; returns the new state or None."""
        c = [x for x in s.pend if x[2] == who]
        if not c:
            return None
        ph, pi, _, exp, _ = c[0]
        if not (ph + self.R <= g <= exp):                                   # X3
            return None
        pos = (ph, pi)
        if s.reg and s.reg[2] != payout and not pos < s.reg[:2]:          # X6
            return None
        claim = s.claim
        if claim:                                                          # X7
            if claim[3] == "rel":
                return None
            if claim[3] == "held" and not pos < claim[:2]:
                return None
        elif s.nf2:
            return None
        reg = s.reg
        if not reg:
            reg = (ph, pi, payout)
        elif reg[2] != payout:
            reg = (ph, pi, payout)
        return s._replace(pend=s.pend - {c[0]}, reg=reg, claim=(ph, pi, payout, "held"), nf2=True)

    def mallory(self, s, g):
        yield ("Mallory: nothing", s)
        if s.junk < self.J:
            yield ("Mallory: junk commit under the public tag",
                   s._replace(pend=s.pend | {(g, 0, f"MJ{s.junk}", g + self.WMAX, False)}, junk=s.junk + 1))
        for x in sorted(s.pend):
            ph, pi, w, exp, r = x
            if not r and ph < g <= exp and g >= exp - self.L:
                yield (f"Mallory: refresh {w}",
                       s._replace(pend=(s.pend - {x}) | {(ph, pi, w, g + self.WMAX, True)}))
        if not s.payer:
            yield ("Mallory: payer commit of n2 to his own script",
                   s._replace(pend=s.pend | {(g, 0, "MP", g + self.WMAX, False)}, payer=True))
        t = self.reveal(s, "MP", PM, g)
        if t is not None:
            yield ("Mallory: payer reveal of n2", t)
        if g >= s.hm and not s.nf2:
            for a in range(max(0, g - self.AW), g):
                if a < self.CT1:      # the tag enters the registry with the commit at CT1
                    yield (f"Mallory: mode-1 spend of n2, anchor {a}", s._replace(nf2=True, mal=True))

    def alice(self, s, g):
        if g == self.CT1:
            s = s._replace(pend=s.pend | {(g, 1, "A1", g + self.WMAX, False)})
        if g == self.CT1 + self.R:
            a1 = [x for x in s.pend if x[2] == "A1"]
            reg = s.reg if s.reg and s.reg[:2] < (self.CT1, 1) else (self.CT1, 1, PA)
            s = s._replace(pend=s.pend - set(a1), reg=reg)
        if g == s.c2:
            s = s._replace(pend=s.pend | {(g, 1, "A2", g + self.WMAX, False)})
        if g == s.c2 + self.R:
            t = self.reveal(s, "A2", PA, g)
            s = t if t is not None else s
        return s

    def end(self, s, g):
        if not s.claim or s.claim[3] != "held":
            return s
        lim = s.claim[:2]
        if self.hold == "registry" and s.reg and s.reg[:2] < lim:
            lim = s.reg[:2]
        if any((x[0], x[1]) < lim for x in s.pend):
            return s
        cl = s.claim[:3] + ("rel",)
        if cl[2] == PA:
            return s._replace(claim=cl, arel=g)
        return s._replace(claim=cl, mal=True)

    def next(self, s):
        g = s.h
        if g >= self.H:
            return
        b = s._replace(pend=frozenset(x for x in s.pend if x[3] >= g))   # expiry removes
        mal = self.mallory(b, g) if g >= self.CT1 + self.R else [("Mallory: nothing", b)]
        for label, m in mal:
            a = self.alice(m, g)
            yield (f"Block {g}: {label}", self.end(a, g)._replace(h=g + 1))


CONFIGS = [
    dict(name="exithold/spec 0.3: a public tag holds a later claim past the late window (X-4)",
         model=lambda: ExitHold("exithold/spec", hold="claim"),
         expect={"HonestN2PaidBeforeLateWindowEnds"}),
    dict(name="exithold/sanity: reveal minimum below the anchor window lets mode 1 steal",
         model=lambda: ExitHold("exithold/short-R", hold="registry", R=1, AW=3, c2s=(3, 4)),
         expect={"FormerPayerCannotTakeN2", "HonestN2PaidBeforeLateWindowEnds"}),
    dict(name="exithold/fixed: hold only by commits earlier than the registry entry",
         model=lambda: ExitHold("exithold/fixed", hold="registry"),
         expect=set()),
    # Spec 0.3.1 SPEC-103 with its position rule (the earliest commit of the reveals that set or
    # kept the payout): n2 may also be committed and revealed before n1 (c2 = 0), which lowers e.
    dict(name="exithold/spec 0.3.1: SPEC-103, n2 committed before or after n1",
         model=lambda: ExitHold("exithold/0.3.1", hold="registry", c2s=(0, 2, 3, 4, 5, 6)),
         expect=set()),
]
