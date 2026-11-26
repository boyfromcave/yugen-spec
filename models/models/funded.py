"""Funded: the funded canary note (spec 0.3.2 §13.2, §13.3.4 SPEC-107) with the outflow rules
(§13.3.5), the pause (§13.3.7), frozen mode (§13.3.8), the settlement and its bounty netting
(§13.3.9, SPEC-105), the canary reserve (SPEC-106) and the single-system canaries (§13.2.1,
SPEC-102), against an adversary who has broken system A only, system B only, or both.

Heights start at 0 (the activation block). Alice's old notes H0 were created before activation
(bucket -1); Alice may deposit one more note of D at any height. Every block admits up to TPB
transactions; a transaction that freezes the pool ends the block's pool activity (each later
transaction is validated frozen, §13.3.4).

Acceptance (the node's verifiers): a false statement in a transaction that carries proofs in
the systems S is accepted iff every system of S is broken. So
  forged transfer (withdrawal, exit of a forged note, forged note, funded-note spend): A and B
  canary root claim: A and B;  system X claim: X;  recursion X claim: X (a proof-system break
  breaks the system's leaf and recursion layers alike).
The adversary's capability (bits: 1 = A, 2 = B) is chosen in the initial state, so every
capability, none included, is explored.

Transactions:
  withdraw a      the forger withdraws a in {1, .., WMAX} by a forged transfer (or releases the
                  exit of a forged note: the same withdrawal since SPEC-100); G + a <= K
                  (queued withdrawals are left to the Outflow model); immediate if a <= tau and
                  I + a <= Ks, else maturing (M unpaused blocks)
  forge note      the forger appends a forged note of value F (once)
  fund spend      the forger spends the funded note (CANARY_VALUE Vc): rule "0.3" vb_out in
                  [Vc, B] (version 0.3); rule "0.3.1" vb_out = BAC exactly (SPEC-107). The
                  withdrawal is exempt (cap, maturity, voiding). The transfer's output note
                  holds the rest: Vc - BAC as an honest balance would make it, or F (forged).
                  Frozen mode at that transaction; a transfer, so invalid while paused.
  root claim      canary root: pays BAC from the root bounty output Ro; frozen mode
  claim X         system X canary: pays BAC from the reserve Rc; freezes if the other system's
                  break stands (K-1), else a canary pause
  claim RX        recursion X canary: pays BAC from Rc (the halt has no bundle to stop here)
  deposit         Alice deposits D (once; not paused or frozen; B + D <= cap)
  signal          miners start a pause (not paused, past the cool-down)
  release         a release confirms the recorded single-system breaks: pays their deferred
                  bounty from Rc's free part (not netted, §13.3.4 item 4) and replaces the
                  systems (the adversary loses that capability)
  other freeze    a release or someone else's canary freezes the pool (no bounty)
  settle          frozen: Alice claims everything, or everything but the deposit (unclaimed L);
                  the adversary claims all its claims or none; buckets by creation height
                  (cut-off Z = freeze height - AW); bounty last: min(max(0, Bc - lambda O), A)
                  with O = max(0, V - B_f), A = Ro + free(Rc) + R (§13.3.9)
Canary funding:
  credit=True   activation puts CANARY_VALUE into B (the fix of finding K-2)
  credit=False  B starts without it, as Theorem V' of statement-theorem.md states
                (sum of unspent note values = B + CANARY_VALUE)
"""

from typing import NamedTuple

A_, B_ = 1, 2
ROOT, FUND, CA, CB, RA, RB = 1, 2, 4, 8, 16, 32
NAMES = {ROOT: "root", FUND: "fund", CA: "A", CB: "B", RA: "RA", RB: "RB"}


class FS(NamedTuple):
    h: int
    n: int            # transactions so far in block h
    brk0: int         # the adversary's capability at the start, bits 1 = A, 2 = B
    brk: int          # broken systems now (a release replaces a broken system)
    stand: int        # recorded single-system breaks not cleared by a release
    B: int
    G: int
    I: int
    pend: tuple       # adversary's maturing outputs (created, amount, unpaused blocks left)
    pe: int           # paused at h iff h < pe
    cool: int
    f: int            # freeze height, -1 if running
    fired: int
    bcl: tuple        # bounty claims in firing order: (canary, deferred part still owed)
    ent: int          # sum of the entitlements of the fired canaries
    bounty: int       # bounty paid to the adversary so far (at claims, by a release, settlement)
    Ro: int
    Rc: int
    unfired: int      # pausing canaries not yet fired
    ext: int          # value the adversary took out of the pool (withdrawals, exempt spend)
    dep: tuple        # Alice's deposit (created, value) or ()
    fnote: tuple      # forged note (created, value) or ()
    frest: tuple      # funded spend's output note (created, value, backed) or ()
    vcl: tuple        # voided adversary outputs (created, amount)
    hout: int         # Alice's transparent value
    forged: bool      # the adversary created forged value (withdrawal or note)
    fdebit: int       # largest pool debit of a canary-firing transaction
    settled: bool
    hloss: int        # Alice's claimed face value not paid
    dafter: int       # Alice's claimed face value in buckets at or after the adversary's first
    paid: int         # the settlement's payout to the adversary's claims
    rnd: int          # what the floors of the pro-rata bucket left unpaid (stays in the pool)
    mask: bool        # checko: the settlement's O was below the accounting over-claim


class Funded:
    def __init__(self, name, *, rule="0.3.1", credit=True, cap=16, K=4, Ks=1, tau=1, Wn=2, M=2,
                 H0=6, D=3, Vc=4, BAC=1, F=8, WMAX=2, Bmin=2, sh_f=250, sh_s=125, sh_r=125,
                 Ob=2, Rc0=4, lam=2, AW=1, P=2, C=2, TPB=2, horizon=5, caps=(0, 1, 2, 3),
                 bound="block", net="0.3.1", ufix=False, checko=False):
        self.name, self.rule, self.credit = name, rule, credit
        self.cap, self.K, self.Ks, self.tau, self.Wn, self.M = cap, K, Ks, tau, Wn, M
        self.H0, self.D, self.Vc, self.BAC, self.F, self.WMAX = H0, D, Vc, BAC, F, WMAX
        self.Bmin, self.sh_f, self.sh_s, self.sh_r = Bmin, sh_f, sh_s, sh_r
        self.Ob, self.Rc0, self.lam, self.AW, self.P, self.C = Ob, Rc0, lam, AW, P, C
        self.TPB, self.H, self.caps, self.bmode = TPB, horizon, caps, bound
        self.net, self.ufix, self.checko = net, ufix, checko
        self.W0 = H0 + D + (Vc if credit else 0) + Ob + Rc0
        self.invariants = [
            ("Conservation", lambda s: self.world(s) == self.W0),
            ("BalanceNonNegative", lambda s: s.B >= 0),
            ("FiringDebitsAtMostBAC", lambda s: s.fdebit <= BAC),
            ("PreFreezeExtractionWithinBound", lambda s: s.ext <= self.bound(s)),
            ("SingleSystemTakesNothingFromThePool",
             lambda s: s.brk0 == 3 or (s.ext == 0 and s.hloss == 0 and s.paid == 0)),
            ("BountyWithinEntitlements", lambda s: s.bounty <= s.ent),
            ("ReserveKeepsBackUnfiredClaims", lambda s: s.Rc >= s.unfired * BAC),
            ("FiringAloneCostsAliceNothing", lambda s: s.forged or s.hloss == 0),
            ("AliceLossWithinTheftAndSeniority", lambda s: s.hloss <= s.ext + s.dafter + s.rnd),
        ]
        if checko:
            self.invariants.append(("OverClaimSeesTheft", lambda s: not s.mask))

    # ---- helpers ---------------------------------------------------------------
    def world(self, s):
        return s.hout + s.ext + s.bounty + s.paid + s.B + s.Ro + s.Rc + sum(p[1] for p in s.pend)

    def E(self, share, B):
        return max(self.Bmin, B * share // 1000)

    def free(self, Rc, unfired):
        return max(0, Rc - unfired * self.BAC)

    def bound(self, s):
        """S-5 bound (per window, SPEC-101) from a break at height 0, plus the exempt spend.
        bound="text": E is the freeze height as §13.3.5 writes it, windows touched by [a, E);
        bound="block": the block holding the freezing transaction counts (finding O-3)."""
        E = (s.f + (1 if self.bmode == "block" else 0)) if s.f >= 0 else s.h + 1
        Em = min(E, s.h + 1 - self.M)
        if s.f >= 0:   # text: E' = the last creation height whose maturity ends before E
            Em = min(Em, E - self.M if self.bmode == "block" else E - self.M - 1)
        nE = (E - 1) // self.Wn + 1 if E > 0 else 0
        nEm = (Em - 1) // self.Wn + 1 if Em > 0 else 0
        b = self.Ks * nE + (self.K - self.Ks) * nEm
        return b + (self.BAC if s.fired & FUND else 0)

    def init(self):
        B0 = self.H0 + (self.Vc if self.credit else 0)
        for brk in self.caps:
            yield FS(0, 0, brk, brk, 0, B0, 0, 0, (), 0, 0, -1, 0, (), 0, 0, self.Ob, self.Rc0, 4, 0,
                     (), (), (), (), self.D, False, 0, False, 0, 0, 0, 0, False)

    def show(self, s):
        cl = ",".join(f"{NAMES[x]}:{r}" for x, r in s.bcl)
        fired = ",".join(NAMES[x] for x in NAMES if s.fired & x)
        return (f"h={s.h} broken={'AB'[0] * (s.brk & 1)}{'B' * (s.brk >> 1)} B={s.B} G={s.G} I={s.I} "
                f"maturing={list(s.pend)} paused<{s.pe} frozen@{s.f} fired=[{fired}] owed=[{cl}] "
                f"Ro={s.Ro} Rc={s.Rc} taken={s.ext} bounty={s.bounty} entitled={s.ent} "
                f"forged={s.forged} dep={s.dep} fnote={s.fnote} frest={s.frest} voided={list(s.vcl)} "
                f"settled={s.settled} alice_loss={s.hloss} junior_alice={s.dafter}")

    # ---- transitions --------------------------------------------------------------
    def next(self, s):
        if s.settled:
            return
        if s.f >= 0:
            yield from self.settle(s)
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
        ext = s.ext
        pend = []
        for (c, a, left) in s.pend:
            if h >= s.pe:                      # an unpaused block counts towards maturity
                left -= 1
            if left <= 0:
                ext += a                       # the forger spends it at once
            else:
                pend.append((c, a, left))
        return s._replace(h=h, n=0, G=G, I=I, pend=tuple(pend), ext=ext)

    def freeze(self, s, h):
        """Frozen mode at a transaction of block h: void the unmatured outputs (credit B)."""
        vcl = tuple(sorted(s.vcl + tuple((c, a) for (c, a, _) in s.pend)))
        credit = sum(a for (_, a, _) in s.pend)
        return s._replace(f=h, pend=(), vcl=vcl, B=s.B + credit)

    def txs(self, s):
        h = s.h
        paused = h < s.pe
        both = s.brk == 3
        if not paused and both:
            for a in range(1, self.WMAX + 1):
                if s.G + a > self.K or s.B < a:
                    continue
                if a <= self.tau and s.I + a <= self.Ks:
                    t = s._replace(G=s.G + a, I=s.I + a, B=s.B - a, ext=s.ext + a, forged=True)
                    yield (f"forger withdraws {a} (immediate)", t)
                else:
                    t = s._replace(G=s.G + a, B=s.B - a, forged=True,
                                   pend=tuple(sorted(s.pend + ((h, a, self.M),))))
                    yield (f"forger withdraws {a} (maturing)", t)
            if not s.fnote:
                yield (f"forger appends a forged note of {self.F}",
                       s._replace(fnote=(h, self.F), forged=True))
            if not s.fired & FUND:
                outs = range(self.Vc, s.B + 1) if self.rule == "0.3" else (self.BAC,)
                for vb in outs:
                    if vb > s.B:
                        continue
                    for rest, backed in ((max(0, self.Vc - vb), True), (self.F, False)):
                        if rest == 0 and not backed:
                            continue
                        t = self.fire(s, FUND, vb, self.sh_f)
                        t = t._replace(B=t.B - vb, ext=t.ext + vb, fdebit=max(t.fdebit, vb),
                                       frest=(h, rest, backed and self.credit) if rest else (),
                                       forged=t.forged or not backed)
                        t = self.freeze(t, h)
                        yield (f"forger spends the funded note: withdraws {vb} (exempt), "
                               f"output note {rest}{'' if backed else ' (forged)'}; FROZEN", t)
        if both and not s.fired & ROOT and s.Ro >= self.BAC:
            t = self.fire(s, ROOT, self.BAC, self.sh_f)
            t = t._replace(Ro=t.Ro - self.BAC, bounty=t.bounty + self.BAC)
            yield ("canary root claim; FROZEN", self.freeze(t, h))
        for x, sysbit, other in ((CA, A_, CB), (CB, B_, CA)):
            if s.brk & sysbit and not s.fired & x:
                freezes = bool(s.stand & (A_ if other == CA else B_))
                t = self.fire(s, x, self.BAC, self.sh_f if freezes else self.sh_s)
                t = t._replace(Rc=t.Rc - self.BAC, unfired=t.unfired - 1, bounty=t.bounty + self.BAC)
                if freezes:
                    yield (f"system {NAMES[x]} claim while the other break stands; FROZEN",
                           self.freeze(t._replace(stand=t.stand | sysbit), h))
                else:
                    pe = max(s.pe, h + self.P + 1)
                    yield (f"system {NAMES[x]} claim; canary pause",
                           t._replace(stand=t.stand | sysbit, pe=pe, cool=pe + self.C))
        for x, sysbit in ((RA, A_), (RB, B_)):
            if s.brk & sysbit and not s.fired & x:
                t = self.fire(s, x, self.BAC, self.sh_r)
                t = t._replace(Rc=t.Rc - self.BAC, unfired=t.unfired - 1, bounty=t.bounty + self.BAC)
                yield (f"recursion {NAMES[x]} claim; bundle-only halt", t)
        if not paused and not s.dep and s.B + self.D <= self.cap:
            yield ("Alice deposits", s._replace(B=s.B + self.D, hout=s.hout - self.D, dep=(h, self.D)))
        if not paused and h >= s.cool:
            yield ("miners signal a pause", s._replace(pe=h + self.P, cool=h + self.P + self.C))
        if s.stand and any(x in (CA, CB) and r > 0 for x, r in s.bcl):
            Rc, bounty, bcl = s.Rc, s.bounty, []
            for x, r in s.bcl:
                if x in (CA, CB) and r > 0:
                    p = min(r, self.free(Rc, s.unfired))
                    Rc, bounty, r = Rc - p, bounty + p, r - p
                bcl.append((x, r))
            yield ("a release confirms the single-system breaks and replaces the systems",
                   s._replace(Rc=Rc, bounty=bounty, bcl=tuple(bcl), brk=s.brk & ~s.stand, stand=0))
        yield ("someone else freezes the pool (a release)", self.freeze(s, h))

    def fire(self, s, x, now, share):
        """Entitlement from B before the firing transaction (§13.3.4)."""
        e = self.E(share, s.B)
        return s._replace(fired=s.fired | x, bcl=s.bcl + ((x, max(0, e - now)),), ent=s.ent + e)

    # ---- settlement -------------------------------------------------------------
    def settle(self, s):
        Z = s.f - self.AW
        for alice_dep in (True, False):
            for adv in (True, False):
                claims = [(-1, self.H0, "alice")]
                if s.dep and alice_dep:
                    claims.append((min(s.dep[0], Z), s.dep[1], "alice"))
                if adv:
                    if s.fnote:
                        claims.append((min(s.fnote[0], Z), s.fnote[1], "adv"))
                    for (c, a) in s.vcl:
                        claims.append((min(c, Z), a, "adv"))
                    if s.frest:
                        claims.append((min(s.frest[0], Z), s.frest[1], "adv"))
                yield (f"settlement (Alice claims the deposit: {alice_dep}; adversary claims: {adv})",
                       self.pay(s, claims))

    def pay(self, s, claims):
        R = s.B
        V = sum(c[1] for c in claims)
        paid = {"alice": 0, "adv": 0}
        rnd = 0
        for b in sorted({c[0] for c in claims}):
            grp = [c for c in claims if c[0] == b]
            Vb = sum(c[1] for c in grp)
            if Vb <= R:
                for c in grp:
                    paid[c[2]] += c[1]
                R -= Vb
            else:
                for c in grp:
                    paid[c[2]] += c[1] * R // Vb
                rnd += R - sum(c[1] * R // Vb for c in grp)
                R = 0
        R = s.B - paid["alice"] - paid["adv"]
        u = 0 if s.fired & FUND else 1
        O = max(0, V + (self.Vc * u if self.ufix else 0) - s.B)
        Bc = sum(r for _, r in s.bcl)
        A = s.Ro + self.free(s.Rc, s.unfired) + R
        if self.net == "fix":      # SPEC-129: capped by the sources, then netted
            amt = max(0, min(Bc, A) - self.lam * O)
        else:                      # 0.3.1 to 0.3.3: netted, then capped
            amt = min(max(0, Bc - self.lam * O), A)
        mask = False
        if self.checko:
            # the over-claim by accounting: what the adversary claims plus what it took out,
            # less Alice's unclaimed value, less the funded note's value once it spent the note
            # (the note's value is the finder's: SPEC-107)
            fc = sum(c[1] for c in claims if c[2] == "adv")
            lh = (s.dep[1] if s.dep else 0) + self.H0 - sum(c[1] for c in claims if c[2] == "alice")
            mask = O < fc + s.ext - lh - (self.Vc if s.fired & FUND else 0)
        x1 = min(amt, s.Ro)
        x2 = min(amt - x1, self.free(s.Rc, s.unfired))
        x3 = amt - x1 - x2
        alice_face = sum(c[1] for c in claims if c[2] == "alice")
        adv_b = [c[0] for c in claims if c[2] == "adv"]
        first = min(adv_b) if adv_b else None
        dafter = sum(c[1] for c in claims if c[2] == "alice" and first is not None and c[0] >= first)
        return s._replace(settled=True, B=R - x3, Ro=s.Ro - x1, Rc=s.Rc - x2,
                          bounty=s.bounty + amt, paid=paid["adv"], hout=s.hout + paid["alice"],
                          hloss=alice_face - paid["alice"], dafter=dafter, rnd=rnd, mask=mask)


CONFIGS = [
    # SPEC-107 as found: 0.3 let the funded-note spend withdraw the whole pool, exempt.
    dict(name="funded/spec 0.3: the funded-note spend withdraws the pool (SPEC-107)",
         model=lambda: Funded("funded/0.3", rule="0.3", credit=True, horizon=2, caps=(3,)),
         expect={"FiringDebitsAtMostBAC", "PreFreezeExtractionWithinBound", "FiringAloneCostsAliceNothing"}),
    # 0.3.1 with the pool balance at activation as Theorem V' states it: B excludes CANARY_VALUE.
    dict(name="funded/spec 0.3.1, canary value outside B (Theorem V') (K-2)",
         model=lambda: Funded("funded/0.3.1-uncredited", credit=False, horizon=3, caps=(3,)),
         expect={"FiringAloneCostsAliceNothing"}),
    # O-3: the extraction bound as §13.3.5 writes it misses the block of the freezing transaction.
    dict(name="funded/spec 0.3.1, the bound's E is the freeze height (O-3)",
         model=lambda: Funded("funded/bound-text", bound="text", horizon=3, caps=(3,)),
         expect={"PreFreezeExtractionWithinBound"}),
    # 0.3.1 with B credited with CANARY_VALUE at activation: every capability, every action.
    dict(name="funded/spec 0.3.1 + K-2 fix: every capability, pause, release, settlement",
         model=lambda: Funded("funded/0.3.1", credit=True, horizon=4),
         expect=set()),
    # Spec 0.3.4 (K-2, O-3, I-2 fixes as SPEC-127 to SPEC-129) without SPEC-131's term: the
    # unspent funded note's value sits in B_f unclaimed and hides theft from O.
    dict(name="funded/spec 0.3.4 without SPEC-131's term: O misses theft up to CANARY_VALUE",
         model=lambda: Funded("funded/0.3.4-no131", net="fix", checko=True, horizon=3, caps=(3,)),
         expect={"OverClaimSeesTheft"}),
    dict(name="funded/spec 0.3.4 (SPEC-127 to SPEC-131): every capability, pause, release, settlement",
         model=lambda: Funded("funded/0.3.4", net="fix", ufix=True, checko=True, horizon=4),
         expect=set()),
]
