"""Upgrade: yugen-spec 0.4.2 SPEC-163 (§13.2.1 "The release rule", items 1 to 5; §7.2) and
SPEC-164 (§13.3.4 "Re-arm"): canary records cleared only at a network upgrade's activation
height, with a BRANCH_ID no earlier one used; the clear re-arms the canary (`unfired` + 1) and
the activation funding brings the reserve up to `unfired * BOUNTY_AT_CLAIM` before the release's
confirmed bounty claims are paid from the free part; the clear and the re-arm are in the
activation block's undo record; reorganisations across the activation height.

Units: BOUNTY_AT_CLAIM 1; two pausing canaries (systems A and B; the recursion canaries follow
the same rule, SPEC-163, and are not modelled separately); CANARY_RESERVE_INIT = INIT; a block
may add a reserve share of 1 (fee income); a claim pays BOUNTY_AT_CLAIM at its transaction and
records a deferred bounty claim of D_OWED, which the release confirming the break pays from the
free part at its activation (what the free part cannot cover stays recorded; later blocks are not
modelled paying it).

Network upgrades activate at the heights ACTS (chain parameters: every branch that reaches one
activates there); stretch k is the heights from the k-th activation to the next. KIND "replaceA": it replaces system A and clears A's record; "none": it clears
no record (the identifier still changes). The attacker holds a genuine break of system A as it ran
before the upgrade: it can compute an A claim for any anchor height under the identifier of
stretch 0 and, only if the upgrade kept A (KIND "none"), under the new identifier published
with the release (stretch 1). Optionally (BCLAIM) a genuine break of B, claimable under either
identifier. Every accepted claim is public: anyone may submit it again. A claim is valid in a
block at y when 1 <= y - anchor <= WA, its record is not set, and (rule "0.4.2") it was computed
under the identifier in effect at y.

Rules:
  rule="0.4.2"             SPEC-163 and SPEC-164 as written
  rule="nobranch"          the upgrade clears the record without a new identifier (R-1)
  rule="undo-without-clear" disconnecting the activation block restores the reserve but not the
                           record, the "accepted since" state or `unfired` (SPEC-163 item 5 left out)
  rule="pay-before-rearm"  the release's confirmed bounty claims are paid from the free part
                           before `unfired` rises and the reserve is funded (SPEC-164's order
                           reversed)
Reorganisations: the tip may be disconnected while the new tip stays at most RD below the highest
tip reached. The attacker can make any claim its break allows at any time, so a replay of a public
claim (a fired one, or one from a disconnected block) is among its moves and is not tracked
separately. At most FMAX reserve shares are added.

Properties:
  NoStaleClaimAccepted    no claim computed under an earlier stretch's identifier is accepted
  NoFreezeFromStaleClaim  no freeze rests on such a claim
  OneAPausePerStretch     at most one accepted A claim in each stretch on the chain
  ReserveCoversUnfired    Rc >= unfired * BOUNTY_AT_CLAIM at every block boundary
  UnfiredAtMostCanaries   0 <= unfired <= 2
  Conservation            Rc + paid at claims + deferred paid = INIT + reserve shares + funding
  FundingWithinClaimsPaid across any sequence of upgrades the funding is at most what claims
                          took from the reserve at their transactions (nothing inflates)
  FundingOnlyShortfall    each activation funds exactly max(0, re-armed * BOUNTY_AT_CLAIM - free
                          part before it): never more (no inflation, nothing paid to bounty claims
                          out of new funding)
  UndoExact               the node's state equals the replay of its chain from genesis
"""

from typing import NamedTuple

CONFIGS = []


class St(NamedTuple):
    recA: bool
    recB: bool
    staleA: bool        # A's record was set by a stale claim
    frozen: bool
    stale_freeze: bool
    end: int
    Rc: int
    unfired: int
    owedA: int
    owedB: int
    paid_now: int
    paid_def: int
    fees: int
    funding: int
    fund_ok: bool
    stale: int
    a_per_stretch: tuple


class U(NamedTuple):
    chain: tuple        # blocks: (claims, fee); claims: ((system, anchor, stretch computed), ...)
    maxh: int
    st: St
    stack: tuple        # undo records: the St before each of the last blocks


class Upgrade:
    def __init__(self, name, *, H=6, ACTS=(3,), WA=2, P=1, INIT=2, D_OWED=1, RD=2, KIND="replaceA",
                 BCLAIM=False, FMAX=2, BREAKALL=False, rule="0.4.2"):
        self.name = name
        self.H, self.ACTS, self.WA, self.P, self.INIT, self.D, self.RD = H, ACTS, WA, P, INIT, D_OWED, RD
        self.KIND, self.BCLAIM, self.FMAX, self.BREAKALL, self.rule = KIND, BCLAIM, FMAX, BREAKALL, rule
        self.ACT = ACTS[0]
        self.invariants = [
            ("NoStaleClaimAccepted", lambda s: s.st.stale == 0),
            ("NoFreezeFromStaleClaim", lambda s: not s.st.stale_freeze),
            ("OneAPausePerStretch", lambda s: all(c <= 1 for c in s.st.a_per_stretch)),
            ("ReserveCoversUnfired", lambda s: s.st.Rc >= s.st.unfired),
            ("UnfiredAtMostCanaries", lambda s: 0 <= s.st.unfired <= 2),
            ("Conservation", lambda s: s.st.Rc + s.st.paid_now + s.st.paid_def == self.INIT + s.st.fees + s.st.funding),
            ("FundingOnlyShortfall", lambda s: s.st.fund_ok),
            ("FundingWithinClaimsPaid", lambda s: s.st.funding <= s.st.paid_now),
            ("UndoExact", lambda s: s.st == self.replay(s.chain)),
        ]

    def st0(self):
        return St(False, False, False, False, False, 0, self.INIT, 2, 0, 0, 0, 0, 0, 0, True, 0, (0,) * (len(self.ACTS) + 1))

    def init(self):
        yield U((), 0, self.st0(), ())

    def show(self, s):
        t = s.st
        return (f"tip={len(s.chain) - 1} chain={list(s.chain)} recA={t.recA}{' (stale)' if t.staleA else ''} "
                f"recB={t.recB} frozen={t.frozen} pause_end={t.end} Rc={t.Rc} unfired={t.unfired} owed=({t.owedA},{t.owedB}) "
                f"paid_now={t.paid_now} paid_deferred={t.paid_def} reserve_shares={t.fees} funding={t.funding} "
                f"fund_ok={t.fund_ok} stale={t.stale} A_claims_per_stretch={t.a_per_stretch}")

    # ---- consensus ------------------------------------------------------------------------
    def stretch(self, y):
        return sum(1 for a in self.ACTS if y >= a)

    def activate(self, t):
        """The activation block's first step (SPEC-163 item 1, SPEC-164)."""
        if self.KIND != "replaceA":
            return t
        free_before = max(0, t.Rc - t.unfired)
        rearm = 1 if t.recA else 0
        if self.rule == "pay-before-rearm":
            pay = min(t.owedA, free_before)
            t = t._replace(Rc=t.Rc - pay, owedA=t.owedA - pay, paid_def=t.paid_def + pay)
        t = t._replace(unfired=t.unfired + rearm, recA=False, staleA=False)
        fund = max(0, t.unfired - t.Rc)
        t = t._replace(Rc=t.Rc + fund, funding=t.funding + fund,
                       fund_ok=t.fund_ok and fund == max(0, rearm - free_before))
        if self.rule != "pay-before-rearm":
            pay = min(t.owedA, max(0, t.Rc - t.unfired))
            t = t._replace(Rc=t.Rc - pay, owedA=t.owedA - pay, paid_def=t.paid_def + pay)
        return t

    def valid(self, t, c, y):
        sysn, a, e = c
        if t.frozen or not (a < y and y - a <= self.WA):
            return False
        if (t.recA if sysn == "A" else t.recB):
            return False
        if self.rule != "nobranch" and e != self.stretch(y):
            return False
        return True

    def accept(self, t, c, y):
        sysn, a, e = c
        stale = e < self.stretch(y)
        pay = 1 if t.unfired > 0 and t.Rc >= 1 else 0
        t = t._replace(Rc=t.Rc - pay, unfired=t.unfired - pay, paid_now=t.paid_now + pay,
                       stale=t.stale + stale)
        if sysn == "A":
            k = self.stretch(y)
            aps = tuple(x + (1 if i == k else 0) for i, x in enumerate(t.a_per_stretch))
            t = t._replace(recA=True, staleA=stale, owedA=t.owedA + self.D, a_per_stretch=aps)
            other, ostale = t.recB, False
        else:
            t = t._replace(recB=True, owedB=t.owedB + self.D)
            other, ostale = t.recA, t.staleA
        if other:
            return t._replace(frozen=True, stale_freeze=stale or ostale)
        return t._replace(end=max(t.end, y + self.P + 1))

    def apply_block(self, t, y, block):
        claims, fee = block
        if y in self.ACTS:
            t = self.activate(t)
        for c in claims:
            if not self.valid(t, c, y):
                return None
            t = self.accept(t, c, y)
        return t._replace(Rc=t.Rc + fee, fees=t.fees + fee)

    def replay(self, chain):
        t = self.st0()
        for y, b in enumerate(chain):
            t = self.apply_block(t, y, b)
        return t

    # ---- moves ------------------------------------------------------------------------------
    def candidates(self, s, y):
        mine = set()
        for a in range(max(0, y - self.WA), y):
            for e in range(len(self.ACTS) + 1):
                # its break is of A as it ran in stretch 0 (every stretch's A if BREAKALL, or
                # if no upgrade replaces A); it may compute a claim under any identifier
                # published by then (a later one is published with its release)
                if e == 0 or self.BREAKALL or self.KIND == "none":
                    mine.add(("A", a, e))
                if self.BCLAIM:
                    mine.add(("B", a, e))
        return sorted(mine)          # a replay of a public claim is one of these

    def next(self, s):
        y = len(s.chain)
        if s.stack and y - 1 >= s.maxh - self.RD + 1 and y >= 1:
            # disconnect the tip: restore from its undo record
            prev = s.stack[-1]
            if self.rule == "undo-without-clear" and y - 1 in self.ACTS and self.KIND == "replaceA":
                prev = prev._replace(recA=s.st.recA, staleA=s.st.staleA, unfired=s.st.unfired,
                                     a_per_stretch=s.st.a_per_stretch)
            yield (f"disconnect block {y - 1}", s._replace(chain=s.chain[:-1], st=prev, stack=s.stack[:-1]))
        if y >= self.H or s.st.frozen:
            return
        cs = [c for c in self.candidates(s, y)]
        a_opts = [()] + [(c,) for c in cs if c[0] == "A"]
        b_opts = [()] + [(c,) for c in cs if c[0] == "B"]
        for ca in a_opts:
            for cb in b_opts:
                for order in ((cb + ca), (ca + cb)) if (ca and cb) else ((ca + cb),):
                    for fee in ((0, 1) if s.st.fees < self.FMAX else (0,)):
                        blk = (order, fee)
                        t = self.apply_block(s.st, y, blk)
                        if t is None:
                            continue
                        stack = (s.stack + (s.st,))[-(self.RD + 1):]
                        lab = f"block {y}" + (" (activation)" if y in self.ACTS else "") + \
                              f": claims {list(order)}, reserve share {fee}"
                        yield (lab, U(s.chain + (blk,), max(s.maxh, y), t, stack))


CONFIGS += [
    dict(name="upgrade/0.4.2 SPEC-163+164: upgrade replaces A, reorganisations across the activation",
         model=lambda: Upgrade("up/0.4.2"), expect=set()),
    dict(name="upgrade/0.4.2 with a genuine B claim (freeze only on current-stretch claims)",
         model=lambda: Upgrade("up/0.4.2-B", BCLAIM=True), expect=set()),
    dict(name="upgrade/0.4.2 an upgrade that clears no record, A kept and still broken",
         model=lambda: Upgrade("up/0.4.2-none", KIND="none", BCLAIM=True), expect=set()),
    dict(name="upgrade/record cleared without a new identifier (R-1 as at 0.4.1)",
         model=lambda: Upgrade("up/nobranch", rule="nobranch", BCLAIM=True),
         expect={"NoStaleClaimAccepted", "NoFreezeFromStaleClaim"}),
    dict(name="upgrade/undo record without the clear and re-arm (SPEC-163 item 5 left out)",
         model=lambda: Upgrade("up/undo", rule="undo-without-clear"),
         expect={"UndoExact", "ReserveCoversUnfired", "FundingOnlyShortfall"}),
    dict(name="upgrade/bounty claims paid before the re-arm (SPEC-164's order reversed)",
         model=lambda: Upgrade("up/payfirst", rule="pay-before-rearm"), expect={"FundingOnlyShortfall"}),
    dict(name="upgrade/0.4.2 two upgrades, the attacker breaks every replacement of A: funding within the claims paid",
         model=lambda: Upgrade("up/0.4.2-two", ACTS=(2, 4), BREAKALL=True, BCLAIM=True), expect=set()),
]
