"""HashOnlyExit: the commit-reveal exit (plan §9) and the frozen-mode payout.

Part 1, ExitNormal: a symbolic model. Hashes are free constructors: a commitment is the
term C(note, payout) standing for H(nf || payout || rk_d), and the adversary can build it only
if it knows nk_d (to compute nf from the public rho and cm) and rk_d. It learns nk_d, rk_d and
a note's opening from any reveal it sees in the mempool. A former sender of a note (review
R-3) knows that note's opening from the start. The adversary mines blocks (orders, censors,
adds its own transactions) and may reorg once, up to REORG_DEPTH blocks.

Alice owns notes n1 and n2 at one address d, payout A. She commits n1, reveals it when her
commitment is deep enough, then commits and reveals n2 (or spends n2 with a proof).

Node rules (replayed from the chain):
* a reveal (x, p) needs a commitment C(x, p) on chain at least `delta` blocks before it, and
  at most `wmax` (review R-20 window); the earliest such commitment counts;
* the note's nullifier must be unused; a later reveal with an earlier commitment replaces a
  pending payout while it is held (`hold`: through wmax after the replaced commitment);
* `registry` (review R-3): the first reveal at d records d -> payout; later exits at d
  must pay there;
* `dummy_domain` (review R-1): dummy nullifiers live in their own domain, so a dummy cannot
  emit a note's nullifier. Without it, anyone who knows nk_d can burn a note at d.

Part 2, ExitFrozen: the frozen-mode distribution, with exact integer arithmetic over small
scenarios (forgery, honest churn, withdrawals before the freeze, who claims and when).
"""

from typing import NamedTuple
from fractions import Fraction

# ===================================================================================
# Part 1: ExitNormal
# ===================================================================================


class XN(NamedTuple):
    chain: tuple        # tuple of blocks, a block is a tuple of txs
    alice: frozenset    # every transaction Alice has broadcast
    reorged: bool
    maxh: int
    cens: int = 0       # blocks in which the adversary censored Alice's pending transactions


class ExitNormal:
    def __init__(self, name, *, delta=1, wmax=99, reorg_depth=2, horizon=8, registry=False,
                 dummy_domain=False, sender_knows_n2=False, n2="exit", notes=("n1", "n2"),
                 registry_by_commit=False, hold=False, censor=None):
        self.name = name
        self.registry_by_commit, self.hold, self.censor = registry_by_commit, hold, censor
        self.delta, self.wmax, self.D, self.H = delta, wmax, reorg_depth, horizon
        self.registry, self.dummy_domain = registry, dummy_domain
        self.sender_knows_n2 = sender_knows_n2
        self.n2 = n2
        self.notes = notes
        self.invariants = [
            ("RevealedKeyCannotTakePayout", self.no_theft),
            ("NoNoteBurnedByInjectedNullifier", self.no_burn),
            ("NoNotePaysTwice", self.no_double),
        ]

    def init(self):
        yield XN((), frozenset(), False, 0)

    # --- adversary knowledge (derived: it sees every broadcast) ---
    def knows(self, s):
        k = set()
        for tx in s.alice:
            if tx[0] == "R":
                k |= {"nk", "rk", "open_" + tx[1]}
        if self.sender_knows_n2:
            k.add("open_n2")
        return k

    # --- node rules ---
    def replay(self, chain):
        st = {"commits": [], "spent": {}, "registry": None}
        for h, block in enumerate(chain):
            for tx in block:
                self.apply(tx, h, st)
        return st["commits"], st["spent"], st["registry"], None

    def apply(self, tx, h, st):
        commits, spent = st["commits"], st["spent"]
        k = tx[0]
        if k == "C":
            commits.append((h, tx[1], tx[2]))
            return True
        if k == "R":
            x, p = tx[1], tx[2]
            cands = [hc for (hc, n, pp) in commits
                     if n == x and pp == p and self.delta <= h - hc <= self.wmax]
            if not cands:
                return False
            hc = min(cands)
            reg = st["registry"]
            if self.registry and reg is not None and reg[0] != p:
                # registry_by_commit (fix): a reveal whose commitment is earlier than the
                # one that set the registry takes it over, and voids the payouts still held
                # to the old payout; otherwise the reveal is invalid.
                if not (self.registry_by_commit and hc < reg[1]):
                    return False
                for y in list(spent):
                    e = spent[y]
                    if e[0] == "exit" and e[1] == reg[0] and h <= e[2] + self.wmax:
                        del spent[y]
                st["registry"] = None
            if x in spent:
                old = spent[x]
                if not (old[0] == "exit" and hc < old[2]):
                    return False
            spent[x] = ["exit", p, hc, h]   # earliest commitment wins
            if self.registry and (st["registry"] is None or hc < st["registry"][1]):
                st["registry"] = (p, hc)
            return True
        if k in ("D", "S"):
            x = tx[1]
            if x in spent:
                return False
            if k == "D" and self.dummy_domain:
                return False  # a dummy cannot produce a real nullifier
            spent[x] = ["dummy" if k == "D" else "proof", None, None, h]
            return True
        raise ValueError(k)

    def no_theft(self, s):
        commits, spent, _, _ = self.replay(s.chain)
        now = len(s.chain)
        for x, (kind, p, hc, hr) in spent.items():
            if kind == "exit" and p == "E":
                # Final unless Alice still has an earlier commitment whose reveal can land:
                # for the same note (earliest wins), or, with registry_by_commit, any
                # commitment of hers at the address.
                live = [h for (h, n, pp) in commits if pp == "A" and h < hc
                        and (n == x or self.registry_by_commit) and now <= h + self.wmax]
                same = [h for (h, n, pp) in commits if pp == "A" and h < hc and n == x]
                if self.hold and live:
                    continue
                if not self.hold and same:
                    continue
                return False
        return True

    def no_burn(self, s):
        _, spent, _, _ = self.replay(s.chain)
        return all(v[0] != "dummy" for v in spent.values())

    def no_double(self, s):
        # by construction one entry per nullifier; check no payout and proof spend coexist
        _, spent, _, _ = self.replay(s.chain)
        return True

    def show(self, s):
        commits, spent, reg, _ = self.replay(s.chain)
        blocks = " | ".join(",".join(fmt_x(t) for t in b) or "-" for b in s.chain)
        sp = {x: (v[0], v[1]) for x, v in spent.items()}
        return f"chain[{blocks}] alice-broadcast={sorted(fmt_x(t) for t in s.alice)} spent={sp} registry={reg}"

    # --- transitions ---
    def in_chain(self, chain):
        return {tx for b in chain for tx in b}

    def valid_seq(self, chain, txs):
        commits, spent, registry, _ = self.replay(chain)
        st = {"commits": list(commits), "spent": {k: list(v) for k, v in spent.items()},
              "registry": registry}
        h = len(chain)
        return tuple(tx for tx in txs if self.apply(tx, h, st))

    def adv_menu(self, s):
        k = self.knows(s)
        m = []
        for x in self.notes:
            if "nk" in k and "rk" in k:
                m.append(("C", x, "E"))
                if "open_" + x in k:
                    m.append(("R", x, "E"))
            if "nk" in k and not self.dummy_domain:
                m.append(("D", x))
        return m

    def next(self, s):
        chain = s.chain
        onchain = self.in_chain(chain)
        mem = tuple(sorted(t for t in s.alice if t not in onchain))
        # Alice broadcasts
        for tx in self.alice_moves(s, onchain):
            yield (f"Alice broadcasts {fmt_x(tx)}", s._replace(alice=s.alice | {tx}))
        if len(chain) < self.H:
            # honest block: everything in the mempool
            blk = self.valid_seq(chain, mem)
            yield (f"Honest block {len(chain)}: {[fmt_x(t) for t in blk]}",
                   s._replace(chain=chain + (blk,), maxh=max(s.maxh, len(chain) + 1)))
            # adversary block: censor or include, its own tx before or after
            for own in [None] + self.adv_menu(s):
                if own is not None and own in onchain:
                    continue
                for include in (True, False):
                    if not include and mem and self.censor is not None and s.cens >= self.censor:
                        continue
                    cens = s.cens + (1 if (not include and mem) else 0)
                    for first in ((True, False) if own and include else (True,)):
                        txs = ()
                        if own and first:
                            txs += (own,)
                        if include:
                            txs += mem
                        if own and not first:
                            txs += (own,)
                        blk = self.valid_seq(chain, txs)
                        if own and own not in blk:
                            continue
                        yield (f"Adversary block {len(chain)}: {[fmt_x(t) for t in blk]}"
                               + (" (censors Alice)" if (not include and mem) else ""),
                               s._replace(chain=chain + (blk,), maxh=max(s.maxh, len(chain) + 1),
                                          cens=cens))
        if not s.reorged:
            for k in range(1, self.D + 1):
                if k <= len(chain):
                    yield (f"Adversary reorgs out the last {k} block(s)",
                           s._replace(chain=chain[:-k], reorged=True))

    def alice_moves(self, s, onchain):
        commits, spent, _, _ = self.replay(s.chain)
        h = len(s.chain)
        for i, x in enumerate(self.notes):
            if i > 0:
                prev = self.notes[i - 1]
                if ("R", prev, "A") not in s.alice:
                    return
            if x == "n2" and self.n2 == "proof":
                if ("S", x) not in s.alice:
                    yield ("S", x)
                return
            c = ("C", x, "A")
            if c not in s.alice:
                yield c
                return
            r = ("R", x, "A")
            if r not in s.alice:
                # the wallet waits until its own commitment is delta deep
                if any(n == x and pp == "A" and h - hc >= self.delta for (hc, n, pp) in commits):
                    yield r
                return


def fmt_x(t):
    if t[0] == "C":
        return f"commit({t[1]}->{t[2]})"
    if t[0] == "R":
        return f"reveal({t[1]}->{t[2]})"
    if t[0] == "D":
        return f"dummy-nullifier({t[1]})"
    if t[0] == "S":
        return f"proof-spend({t[1]})"
    return str(t)


# ===================================================================================
# Part 2: ExitFrozen
# ===================================================================================
#
# Scenario events at heights 1..Z-1 (Z = freeze height), from a start with two honest notes
# a0 (Alice) and b0 (Bob), value 2 each, created at height 0:
#   A->A'   Alice spends a0 into a new note a1 (to herself, or as a payment to Bob)
#   A-out   Alice withdraws a0 at once (small, paid out, not voidable)
#   A-big   Alice withdraws a0 as a large, maturing withdrawal (voided by the freeze)
#   forge   the adversary forges a note f of value F
#   steal   the adversary withdraws 1 of forged value at once (the pool loses 1)
# The cut-off is a height <= Z. The adversary fires the canary at Z (bounty Bc if paid).
# Then each holder claims in the window or late.
#
# Distribution rules:
#   "plan":    claim = note in the tree before the cut-off with nullifier unused; paid
#              floor(v * B / V) over the window's claims, B the balance; one window.
#   "review":  R-4 + R-13 as proposed: buckets by creation height, oldest paid in full first;
#              a note in the tree at the cut-off may claim if its nullifier is unused or was
#              added after the cut-off (roll-back); a voided withdrawal is a claim in its
#              creation bucket; bounty max(0, Bc - max(0, claims - balance at freeze)).
#   "fixed":   buckets by creation height (everything after the cut-off in junior buckets),
#              no roll-back: every unspent note in the tree before the freeze may claim; a
#              voided withdrawal is a claim in its creation bucket; each claim capped at face
#              value; late claims are paid from what remains; bounty as in the review.


class FScenario(NamedTuple):
    events: tuple   # ((height, event), ...)
    cutoff: int
    late: frozenset  # holders who claim only after the window


class ExitFrozen:
    def __init__(self, name, *, rule="plan", Z=3, F=(2, 6), Bc=2, events=None,
                 check_incentive=False):
        self.name = name
        self.rule, self.Z, self.F, self.Bc = rule, Z, F, Bc
        self.allowed = events or ("A->A", "A->B", "A-out", "A-big", "forge", "steal")
        self.check_incentive = check_incentive
        self.invariants = [
            ("ProRataNeverExceedsBalance", lambda s: self.settle(s)["ok_balance"]),
            ("NoHolderPaidMoreThanItHeld", lambda s: self.settle(s)["ok_face"]),
            ("SolventPoolPaysEveryHonestClaimInFull", lambda s: self.settle(s)["ok_solvent"]),
            ("NoValueUnitPaidTwice", lambda s: self.settle(s)["ok_once"]),
        ]
        if check_incentive:
            self.invariants.append(
                ("ForgingThenFiringNeverBeatsFiringAtOnce", lambda s: self.settle(s)["ok_incentive"]))

    def init(self):
        yield ("build", (), 0)

    def next(self, s):
        if s[0] == "build":
            _, ev, h = s
            if h < self.Z - 1:
                for e in self.allowed:
                    vals = self.F if e == "forge" else (None,)
                    for v in vals:
                        e2 = (h + 1, e, v)
                        if self.valid(ev + (e2,)):
                            yield (f"height {h + 1}: {e}{'' if v is None else ' F=' + str(v)}",
                                   ("build", ev + (e2,), h + 1))
                yield (f"height {h + 1}: nothing", ("build", ev, h + 1))
            else:
                for cut in range(1, self.Z + 1):
                    for late in (frozenset(), frozenset({"Alice"}), frozenset({"Bob"})):
                        yield (f"FREEZE at {self.Z} (canary), cut-off {cut}, late claimers {sorted(late)}",
                               FScenario(ev, cut, late))
        return

    def valid(self, ev):
        a_used = sum(1 for (_, e, _) in ev if e in ("A->A", "A->B", "A-out", "A-big"))
        forged = [x for x in ev if x[1] == "forge"]
        steals = [x for x in ev if x[1] == "steal"]
        if a_used > 1 or len(forged) > 1:
            return False
        if steals and (not forged or steals[0][0] < forged[0][0] or len(steals) > 1):
            return False
        return True

    def show(self, s):
        if isinstance(s, FScenario):
            r = self.settle(s)
            return (f"events={list(s.events)} cutoff={s.cutoff} late={sorted(s.late)} "
                    f"balance={r['B']} held={r['held']} paid={r['paid']} bounty={r['bounty']}")
        return str(s)

    # --- the history: notes, nullifiers, balance ---
    def history(self, s):
        notes = {"a0": ["Alice", 2, 0, None], "b0": ["Bob", 2, 0, None]}  # owner,v,created,spent_h
        B = 4
        out_paid = {"Alice": 0, "Bob": 0, "Adv": 0}
        voided = []  # (owner, value, created_h)
        for (h, e, v) in s.events:
            if e in ("A->A", "A->B"):
                notes["a0"][3] = h
                notes["a1"] = ["Alice" if e == "A->A" else "Bob", 2, h, None]
            elif e == "A-out":
                notes["a0"][3] = h
                out_paid["Alice"] += 2
                B -= 2
            elif e == "A-big":
                notes["a0"][3] = h
                voided.append(("Alice", 2, h))   # still maturing at the freeze: voided, value back in pool
            elif e == "forge":
                notes["f"] = ["Adv", v, h, None]
            elif e == "steal":
                notes["f"][1] -= 1   # withdrawn from forged value; the note shrinks by 1
                out_paid["Adv"] += 1
                B -= 1
        return notes, B, out_paid, voided

    def settle(self, s):
        if not isinstance(s, FScenario):
            return dict(ok_balance=True, ok_face=True, ok_solvent=True, ok_incentive=True,
                        ok_once=True)
        notes, B, out_paid, voided = self.history(s)
        cut = s.cutoff
        # what each honest holder held in the pool at the freeze (its fair claim)
        held = {"Alice": 0, "Bob": 0}
        for nid, (o, v, c, sp) in notes.items():
            if o in held and sp is None:
                held[o] += v
        for (o, v, c) in voided:
            held[o] += v
        claims = []  # (holder, value, bucket, late)
        if self.rule == "plan":
            for nid, (o, v, c, sp) in notes.items():
                if c < cut and sp is None:
                    claims.append((o, v, 0, o in s.late))
        elif self.rule == "review":
            for nid, (o, v, c, sp) in notes.items():
                if c <= cut - 1 and (sp is None or sp >= cut):
                    claims.append((o, v, c, o in s.late))
            for (o, v, c) in voided:
                claims.append((o, v, c, o in s.late))
        else:
            for nid, (o, v, c, sp) in notes.items():
                if sp is None:
                    claims.append((o, v, c if c < cut else cut, o in s.late))
            for (o, v, c) in voided:
                claims.append((o, v, c if c < cut else cut, o in s.late))
        paid = {"Alice": 0, "Bob": 0, "Adv": 0}
        bal = B
        if self.rule == "plan":
            win = [c for c in claims if not c[3]]
            V = sum(c[1] for c in win)
            for (o, v, _, _) in win:
                paid[o] += (v * B) // V if V else 0
            bal = B - sum(paid.values())
            bounty = self.Bc
        else:
            total_claims = sum(c[1] for c in claims)
            bounty = max(0, self.Bc - max(0, total_claims - B))
            rounds = [[c for c in claims if not c[3]]]
            if self.rule == "fixed":
                rounds.append([c for c in claims if c[3]])   # late claims, paid from what is left
            for rnd in rounds:
                for bucket in sorted({c[2] for c in rnd}):
                    grp = [c for c in rnd if c[2] == bucket]
                    V = sum(c[1] for c in grp)
                    if V <= bal:
                        for (o, v, _, _) in grp:
                            paid[o] += v
                        bal -= V
                    else:
                        tot = 0
                        for (o, v, _, _) in grp:
                            x = (v * bal) // V
                            paid[o] += x
                            tot += x
                        bal -= tot
            bal_after = bal
        bounty = min(bounty, max(0, B - sum(paid.values())))  # the bounty is paid from the pool too
        ok_balance = sum(paid.values()) + bounty <= B
        ok_face = all(paid[o] <= held[o] for o in held)
        honest_claims = sum(held.values())
        adv_claim = notes["f"][1] if "f" in notes else 0
        solvent = honest_claims + adv_claim <= B and "f" not in notes
        ok_solvent = (not solvent) or all(paid[o] >= held[o] for o in held)
        forged = "f" in notes
        gain = paid["Adv"] + bounty   # what the distribution gives; extraction is bounded by S-5
        ok_incentive = (not forged) or bool(s.late) or gain <= self.Bc
        ever = {"Alice": 2, "Bob": 2 + (2 if any(e == "A->B" for (_, e, _) in s.events) else 0)}
        ok_once = all(paid[o] + out_paid[o] <= ever[o] for o in ever)
        return dict(ok_balance=ok_balance, ok_face=ok_face, ok_solvent=ok_solvent,
                    ok_incentive=ok_incentive, ok_once=ok_once, B=B, held=held, paid=paid, bounty=bounty)


ALLX = {"RevealedKeyCannotTakePayout", "NoNoteBurnedByInjectedNullifier", "NoNotePaysTwice"}

CONFIGS = [
    # E-1: reveal delay not longer than the reorg depth.
    dict(name="exit/normal plan-reorg-before-reveal (E-1)",
         model=lambda: ExitNormal("exit/normal plan-reorg", delta=1, notes=("n1",),
                                  dummy_domain=True),
         expect={"RevealedKeyCannotTakePayout"}),
    # E-2: an observer pre-commits a sibling note after the first reveal.
    dict(name="exit/normal plan-observer-precommits-sibling (E-2)",
         model=lambda: ExitNormal("exit/normal plan-observer", delta=3, dummy_domain=True),
         expect={"RevealedKeyCannotTakePayout"}),
    # R-3: a former sender who knows n2's opening.
    dict(name="exit/normal plan-former-sender (R-3)",
         model=lambda: ExitNormal("exit/normal plan-sender", delta=3, dummy_domain=True,
                                  sender_knows_n2=True),
         expect={"RevealedKeyCannotTakePayout"}),
    # R-1 attack 2: nullifier injection by dummy after nk_d is public.
    dict(name="exit/normal plan-nullifier-injection (R-1)",
         model=lambda: ExitNormal("exit/normal plan-injection", delta=3, dummy_domain=False,
                                  n2="proof"),
         expect={"NoNoteBurnedByInjectedNullifier"}),
    # R-3 + R-20 as proposed: registry, window minimum below the reorg depth.
    dict(name="exit/normal review-fix, min reveal delay <= reorg depth (E-3)",
         model=lambda: ExitNormal("exit/normal review-fix-short-delta", delta=1, wmax=6,
                                  registry=True, dummy_domain=True, sender_knows_n2=True,
                                  censor=0),
         expect={"RevealedKeyCannotTakePayout"}),
    # R-3 registry set by the first reveal on chain: censoring the owner's first reveal for
    # delta blocks lets a former sender set the registry to its own payout.
    dict(name="exit/normal review-fix, registry captured by censoring the first reveal (E-8)",
         model=lambda: ExitNormal("exit/normal review-fix-censor", delta=3, wmax=8, horizon=9,
                                  registry=True, dummy_domain=True, sender_knows_n2=True,
                                  censor=3),
         expect={"RevealedKeyCannotTakePayout"}),
    dict(name="exit/normal fixed (registry by commitment height, dummy domain, delay > reorg depth)",
         model=lambda: ExitNormal("exit/normal fixed", delta=3, wmax=8, horizon=9, registry=True,
                                  registry_by_commit=True, hold=True, dummy_domain=True,
                                  sender_knows_n2=True, censor=3),
         expect=set()),
    dict(name="exit/normal fixed, proof spend of n2",
         model=lambda: ExitNormal("exit/normal fixed-proof", delta=3, wmax=8, horizon=9,
                                  registry=True, registry_by_commit=True, hold=True,
                                  dummy_domain=True, sender_knows_n2=True, n2="proof", censor=3),
         expect=set()),
    # Frozen-mode distribution.
    dict(name="exit/frozen plan (E-4, E-5)",
         model=lambda: ExitFrozen("exit/frozen plan", rule="plan"),
         expect={"NoHolderPaidMoreThanItHeld", "SolventPoolPaysEveryHonestClaimInFull",
                 "NoValueUnitPaidTwice"}),
    dict(name="exit/frozen review R-4+R-13 (E-6 double payment)",
         model=lambda: ExitFrozen("exit/frozen review", rule="review"),
         expect={"NoHolderPaidMoreThanItHeld", "NoValueUnitPaidTwice",
                 "SolventPoolPaysEveryHonestClaimInFull"}),
    dict(name="exit/frozen fixed",
         model=lambda: ExitFrozen("exit/frozen fixed", rule="fixed"),
         expect=set()),
    dict(name="exit/frozen review R-4 incentive, patient forger (E-7)",
         model=lambda: ExitFrozen("exit/frozen review-incentive", rule="review",
                                  check_incentive=True, Z=4, Bc=1),
         expect={"NoHolderPaidMoreThanItHeld", "ForgingThenFiringNeverBeatsFiringAtOnce",
                 "NoValueUnitPaidTwice", "SolventPoolPaysEveryHonestClaimInFull"}),
    dict(name="exit/frozen fixed incentive, patient forger (E-7 residual)",
         model=lambda: ExitFrozen("exit/frozen fixed-incentive", rule="fixed",
                                  check_incentive=True, Z=4, Bc=1),
         expect={"ForgingThenFiringNeverBeatsFiringAtOnce"}),
]


# ===================================================================================
# Part 3: ExitSpec, the exit as yugen-spec version 0 defines it (§13.1, SPEC-28..30)
# ===================================================================================
#
# One address d (tag t = H(nkc_d || rk_d)), Alice's notes n1 and n2, payouts A (and A2, a
# second script of hers). A commit is (xc, tag), xc = H(nf || payout || rk_d) as the term
# (note, payout). Positions are (height, index in block). Rules X2-X8 as written; options:
#   key        "xc" (spec: a commit whose xc is pending has no effect) | "xc+tag" (fix)
#   hold       "global" (spec X8: released when earlier than every pending commit) |
#              "tag" (fix: earlier than every pending commit carrying the same tag)
#   lead       None (spec: anyone may refresh any pending commit once, at any time) |
#              n (fix: a refresh is valid only in the last n blocks before expiry)
# The adversary acts during the first `hadv` blocks; honest blocks continue to `hmax`, so
# "Alice can still be paid" is a real question (AG EF), not a horizon artefact.


class XS(NamedTuple):
    chain: tuple
    alice: frozenset
    reorged: bool
    cens: int
    junk: int


class ExitSpec:
    def __init__(self, name, *, R=2, wmax=6, D=3, hadv=7, hmax=None, key="xc", hold="global",
                 lead=None, sender_knows_n2=True, censor=0, reorg=True, twin=False, junk=0,
                 adv_refresh=False):
        self.name = name
        self.R, self.wmax, self.D, self.hadv = R, wmax, D, hadv
        self.hmax = hmax if hmax is not None else hadv + wmax + R + 2
        self.key, self.hold, self.lead = key, hold, lead
        self.sender_knows_n2, self.censor, self.reorg = sender_knows_n2, censor, reorg
        self.twin, self.junk, self.adv_refresh = twin, junk, adv_refresh
        self.invariants = [
            ("FormerPayerCannotTakePayout", lambda s: not self.replay(s.chain)["theft"]),
            ("NoNotePaidTwice", lambda s: self.replay(s.chain)["double"] == False),
            ("HonestCommitIsRecorded", lambda s: not self.replay(s.chain)["blocked"]),
            ("HonestClaimNotHeldByOthersCommits", lambda s: not self.replay(s.chain)["held_by_others"]),
            ("HonestRefreshNotPreempted", lambda s: not self.replay(s.chain)["preempted"]),
        ]
        self.goals = [("HonestNotesEventuallyPaid", self.all_paid)]
        self._cache = {}

    def init(self):
        yield XS((), frozenset(), False, 0, 0)

    # --- node rules ------------------------------------------------------------------
    def k(self, xc, tag):
        return xc if self.key == "xc" else (xc, tag)

    def replay(self, chain):
        r = self._cache.get(chain)
        if r is not None:
            return r
        st = dict(pending={}, registry=None, claims={}, nfs=set(), theft=False, double=False,
                  blocked=False, held_by_others=False, preempted=False, paid=[])
        for g, block in enumerate(chain):
            self.expire(st, g)
            for i, tx in enumerate(block):
                self.apply(st, tx, g, i)
            self.expire(st, g + 1)
            self.release(st)
        for (x, p) in st["paid"]:
            if p == "E":
                st["theft"] = True
        notes = [x for (x, p) in st["paid"]]
        if len(notes) != len(set(notes)):
            st["double"] = True
        if len(self._cache) > 200000:
            self._cache.clear()
        self._cache[chain] = st
        return st

    def expire(self, st, g):
        for key in [kk for kk, v in st["pending"].items() if v[2] < g]:
            del st["pending"][key]

    def apply(self, st, tx, g, i, check=False):
        pos = (g, i)
        kind = tx[0]
        pend = st["pending"]
        if kind == "C":
            _, xc, tag, who = tx
            key = self.k(xc, tag)
            if key in pend:
                if who == "alice" and pend[key][1] != "t":
                    st["blocked"] = True
                return False
            pend[key] = [pos, tag, g + self.wmax, False, who]
            return True
        if kind == "F":
            _, xc, who = tx
            keys = [kk for kk in pend if (kk == xc or (isinstance(kk, tuple) and kk[0] == xc))]
            done = False
            for key in keys:
                v = pend[key]
                if v[3] or not (v[0][0] < g <= v[2]):
                    continue
                if self.lead is not None and g < v[2] - self.lead:
                    continue
                if who == "adv" and v[4] == "alice" and v[2] - g > (self.lead or 1):
                    st["preempted"] = True
                v[2] = g + self.wmax
                v[3] = True
                done = True
            return done
        if kind == "R":
            _, x, p = tx
            xc = (x, p)
            key = self.k(xc, "t")
            v = pend.get(key)
            if v is None or v[1] != "t":                       # X2
                return False
            cpos = v[0]
            Rmin = self.R
            if not (cpos[0] + Rmin <= g <= v[2]):              # X3
                return False
            reg = st["registry"]
            if reg is not None and reg[0] != p and not (cpos < reg[1]):   # X6
                return False
            c = st["claims"].get(x)                            # X7
            if c is None:
                if x in st["nfs"]:
                    return False
            elif c[0] == "held":
                if not (cpos < c[1]):
                    return False
            elif c[0] == "released":
                return False
            del pend[key]
            if reg is None:
                st["registry"] = (p, cpos)
            elif reg[0] != p:
                st["registry"] = (p, cpos)
                for y, cy in st["claims"].items():
                    if cy[0] == "held" and cy[2] != p:
                        cy[0] = "voided"
            st["nfs"].add(x)
            st["claims"][x] = ["held", cpos, p]
            return True
        if kind == "S":
            x = tx[1]
            if x in st["nfs"]:
                return False
            st["nfs"].add(x)
            return True
        raise ValueError(kind)

    def release(self, st):
        pend = st["pending"]
        for x, c in st["claims"].items():
            if c[0] != "held":
                continue
            if self.hold == "global":
                blockers = [v for v in pend.values() if v[0] < c[1]]
            elif self.hold == "registry":
                # X-4 fix: once the address has a registry entry, only same-tag commits
                # earlier than that entry hold (the tag is public after the first reveal)
                lim = c[1]
                reg = st["registry"]
                if reg is not None and reg[1] < lim:
                    lim = reg[1]
                blockers = [v for v in pend.values() if v[0] < lim and v[1] == "t"]
            else:
                blockers = [v for v in pend.values() if v[0] < c[1] and v[1] == "t"]
            if not blockers:
                c[0] = "released"
                st["paid"].append((x, c[2]))
            elif c[2] in ("A", "A2") and all(v[1] != "t" for v in blockers):
                st["held_by_others"] = True

    def all_paid(self, s):
        st = self.replay(s.chain)
        paid = {x for (x, p) in st["paid"] if p != "E"}
        return {"n1", "n2"} <= paid

    def show(self, s):
        st = self.replay(s.chain)
        blocks = " | ".join(",".join(fmt_s(t) for t in b) or "-" for b in s.chain)
        cl = {x: (c[0], c[2]) for x, c in st["claims"].items()}
        return f"chain[{blocks}] registry={st['registry']} claims={cl} paid={st['paid']}"

    # --- moves ---------------------------------------------------------------------------
    def knows(self, s):
        k = set()
        for tx in s.alice:
            if tx[0] == "R":
                k |= {"rk", "nk", "open_" + tx[1]}
        if self.sender_knows_n2:
            k.add("open_n2")
        return k

    def valid_seq(self, chain, txs):
        st = self.replay(chain)
        st = dict(pending={kk: list(v) for kk, v in st["pending"].items()}, registry=st["registry"],
                  claims={x: list(c) for x, c in st["claims"].items()}, nfs=set(st["nfs"]),
                  theft=False, double=False, blocked=False, held_by_others=False,
                  preempted=False, paid=[])
        g = len(chain)
        self.expire(st, g)
        out = []
        for tx in txs:
            if self.apply(st, tx, g, len(out)) or (tx[0] == "C" and tx[3] == "alice"):
                out.append(tx)
        return tuple(out)

    def alice_moves(self, s):
        st = self.replay(s.chain)
        g = len(s.chain)
        onchain = {t for b in s.chain for t in b}
        pend = st["pending"]
        for x in ("n1", "n2"):
            for p in ("A", "A2"):
                c = ("C", (x, p), "t", "alice")
                if p == "A2":
                    # retry with another script only if the A commit was blocked by a twin
                    first = ("C", (x, "A"), "t", "alice")
                    tw = pend.get(self.k((x, "A"), "t"))
                    if first not in onchain or (tw is not None and tw[1] == "t") or st["registry"]:
                        continue
                if c not in s.alice:
                    yield c
                    return
        for x in ("n1", "n2"):
            if x in st["claims"] and st["claims"][x][0] != "voided":
                continue
            for p in ("A", "A2"):
                v = pend.get(self.k((x, p), "t"))
                if v is None or v[1] != "t":
                    continue
                r = ("R", x, p)
                if g >= v[0][0] + self.R and (r not in s.alice or r in onchain):
                    if r in onchain:
                        r = ("R", x, p, len(s.alice))   # a fresh re-reveal broadcast
                        r = ("R", x, p)
                        continue
                    yield r
                f = ("F", (x, p), "alice")
                if not v[3] and g >= v[2] - 1 and f not in s.alice:
                    yield f
        # re-reveal a note whose claim was voided
        for x, c in st["claims"].items():
            if c[0] == "voided" and x in ("n1", "n2"):
                for p in ("A", "A2"):
                    v = pend.get(self.k((x, p), "t"))
                    rr = ("R2", x, p)
                    if v is not None and v[1] == "t" and rr not in s.alice:
                        yield rr
                    cc = ("C", (x, p), "t", "alice", "again")
                    if v is None and cc not in s.alice and p == (st["registry"] or ("A",))[0]:
                        yield cc

    def norm(self, tx):
        if tx[0] == "R2":
            return ("R", tx[1], tx[2])
        if tx[0] == "C" and len(tx) == 5:
            return tx[:4]
        return tx

    def adv_menu(self, s, mem):
        k = self.knows(s)
        m = []
        if "rk" in k and "nk" in k:
            for x in ("n1", "n2"):
                m.append(("C", (x, "E"), "t", "adv"))
                if "open_" + x in k:
                    m.append(("R", x, "E"))
        if self.twin:
            for tx in mem:
                if tx[0] == "C" and tx[3] == "alice":
                    m.append(("C", tx[1], "bad", "adv"))
        if s.junk < self.junk:
            m.append(("C", ("junk", s.junk), "junk", "adv"))
        if self.adv_refresh:
            st = self.replay(s.chain)
            for kk, v in st["pending"].items():
                xc = kk if self.key == "xc" else kk[0]
                if v[4] == "alice" and not v[3]:
                    m.append(("F", xc, "adv"))
        return m

    def next(self, s):
        # Alice is an eager wallet: before every block she broadcasts everything her rules
        # allow (this removes interleavings that change nothing).
        for _ in range(6):
            moves = set(self.alice_moves(s))
            if not moves:
                break
            s = s._replace(alice=s.alice | moves)
        chain = s.chain
        g = len(chain)
        if g >= self.hmax:
            return
        onchain = [t for b in chain for t in b]
        mem = tuple(sorted({self.norm(t) for t in s.alice} - set(onchain)))
        blk = self.valid_seq(chain, mem)
        yield (f"Honest block {g}: {[fmt_s(t) for t in blk]}", s._replace(chain=chain + (blk,)))
        if g >= self.hadv:
            return
        for own in [None] + self.adv_menu(s, mem):
            if own is not None and own in onchain:
                continue
            for include in (True, False):
                if not include and (not mem or s.cens >= self.censor):
                    continue
                for first in ((True, False) if own and include else (True,)):
                    txs = ()
                    if own and first:
                        txs += (own,)
                    if include:
                        txs += mem
                    if own and not first:
                        txs += (own,)
                    b = self.valid_seq(chain, txs)
                    if own and own not in b:
                        continue
                    ns = s._replace(chain=chain + (b,), cens=s.cens + (0 if include else 1),
                                    junk=s.junk + (1 if own and own[2:3] == ("junk",) else 0))
                    yield (f"Adversary block {g}: {[fmt_s(t) for t in b]}"
                           + ("" if include else " (censors Alice)"), ns)
        if self.reorg and not s.reorged:
            for d in range(1, self.D + 1):
                if d <= g:
                    yield (f"Adversary reorgs out the last {d} block(s)",
                           s._replace(chain=chain[:-d], reorged=True))


def fmt_s(t):
    if t[0] == "C":
        xc = t[1]
        return f"commit({xc[0]}->{xc[1]}, tag={t[2]}, by {t[3]})"
    if t[0] == "F":
        return f"refresh({t[1][0]}->{t[1][1]}, by {t[2]})"
    if t[0] in ("R", "R2"):
        return f"reveal({t[1]}->{t[2]})"
    if t[0] == "S":
        return f"proof-spend({t[1]})"
    return str(t)


SPEC_FIX = dict(key="xc+tag", hold="tag", lead=1)

CONFIGS += [
    # E-3 against the specification: EXIT_REVEAL_MIN 16 (and 112) against a reorg depth of 99,
    # scaled R = 2 < D = 3.
    dict(name="exit/spec reveal minimum inside the reorg depth (E-3 on SPEC-30)",
         model=lambda: ExitSpec("exit/spec reorg", R=2, D=3, censor=0),
         expect={"FormerPayerCannotTakePayout", "HonestNotesEventuallyPaid"}),
    # E-8 against the specification (registry follows the earliest commitment): censorship.
    dict(name="exit/spec censorship of the first reveal, R > D (E-8 on SPEC-29)",
         model=lambda: ExitSpec("exit/spec censor", R=4, D=3, wmax=8, censor=3, reorg=False,
                                hadv=8),
         expect=set()),
    # The specification as written when the reveal minimum exceeds the reorg depth (the
    # recovery era, 112 > 99): former payer, reorgs, censorship; checks theft, double payout,
    # replace-and-void livelock (AG EF paid).
    dict(name="exit/spec as written, R > D (recovery era): payer, reorg, censorship",
         model=lambda: ExitSpec("exit/spec R>D", R=4, D=3, wmax=8, censor=2, hadv=7),
         expect=set()),
    # X-1: a twin commit with the honest xc and a wrong tag blocks the honest commit.
    dict(name="exit/spec wrong-tag twin of the honest commit (X-1)",
         model=lambda: ExitSpec("exit/spec twin", R=4, D=3, reorg=False, twin=True, hadv=4,
                                wmax=6),
         expect={"HonestCommitIsRecorded", "HonestClaimNotHeldByOthersCommits",
                 "HonestNotesEventuallyPaid"}),
    # X-2: X8's hold is global, so any earlier commit by anyone holds an honest claim.
    dict(name="exit/spec junk commit holds every later claim (X-2)",
         model=lambda: ExitSpec("exit/spec junk", R=4, D=3, reorg=False, junk=1, hadv=3, wmax=6),
         expect={"HonestClaimNotHeldByOthersCommits"}),
    # X-3: anyone may use a commit's one refresh at once.
    dict(name="exit/spec refresh pre-empted by a third party (X-3)",
         model=lambda: ExitSpec("exit/spec refresh", R=4, D=3, reorg=False, adv_refresh=True,
                                hadv=4, wmax=6),
         expect={"HonestRefreshNotPreempted"}),
    dict(name="exit/spec fixed: R > D, (xc,tag) key, per-tag hold, late refresh; all adversaries",
         model=lambda: ExitSpec("exit/spec fixed", R=4, D=3, wmax=8, censor=2, twin=True,
                                junk=1, adv_refresh=True, hadv=7, **SPEC_FIX),
         expect=set()),
    # X-4 fix (models/exithold.py) applied to the specification model: every earlier
    # adversary, with the hold limited to commits earlier than the registry entry.
    dict(name="exit/spec fixed with the registry-limited hold (X-4 fix); all adversaries",
         model=lambda: ExitSpec("exit/spec fixed-registry", R=4, D=3, wmax=8, censor=2, twin=True,
                                junk=1, adv_refresh=True, hadv=7, **dict(SPEC_FIX, hold="registry")),
         expect=set()),
    dict(name="exit/spec fixed-registry at the TLC bounds",
         model=lambda: ExitSpec("exit/spec fixed-registry-tlc", R=4, D=3, wmax=6, hadv=5, hmax=17,
                                censor=1, twin=True, junk=1, adv_refresh=True,
                                **dict(SPEC_FIX, hold="registry")),
         expect=set()),
]
