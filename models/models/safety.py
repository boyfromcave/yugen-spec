"""Safety: frozen mode, exit maturity, the outflow cap and the value-cap ratchet (plan §9, §15).

Four models and one functional check:

SafetyFreeze   frozen mode entered by canary, miner signal or release; the bundle-only halt;
               exit maturity and voiding; anonymous-vault funding (§15 A).
SafetyExtract  a forger who has broken both proof systems extracts value through small
               withdrawals, large (maturing) withdrawals, vault funding and, as a miner,
               fees; honest deposits; the outflow window; a freeze at a time the adversary
               does not control. Checks the extraction bound as a formula.
SafetyStarve   an honest small withdrawal against an attacker who fills the window first in
               every block (the miner orders the block).
ratchet        cap(h) = min(Cmax, C0 * 2^((h - h0) / P)) and its integer replacement.

Heights are block indices. Parameters are scaled down; each is named so the scaling is
explicit: S/need for the miner signal (288 coinbases, 80%), M for maturity (1,152 blocks),
Wn and K for the outflow window and cap, Ks for the immediate (non-maturing) budget.
"""

from fractions import Fraction
from typing import NamedTuple
import math


def nw(a, b, wn):
    """Number of outflow windows touched by the block interval [a, b)."""
    if b <= a:
        return 0
    return (b - 1) // wn - a // wn + 1


# ===================================================================================
# SafetyFreeze
# ===================================================================================

class FZ(NamedTuple):
    h: int
    frozen: str           # "" | "signal" | "canary" | "release"
    halt: bool            # bundle-only halt
    sig: tuple            # last S coinbase halt tags
    canary: bool          # a canary has fired on this chain
    exits: tuple          # (created_h, owner, kind, status, hit)
    yed: int              # YED minted by pool-funded vaults and still in circulation
    bad_activity: bool    # a deposit, transfer or proof withdrawal accepted after a canary
    bad_bundle: bool      # a bundle accepted under the bundle-only halt
    bad_spend: bool       # an exit spent although a freeze began before its maturity
    claim_blocked: bool   # a claim on an under-collateralised vault was refused


class SafetyFreeze:
    """Rules:
    canary_effect  "block_end": frozen mode takes effect when the block is connected
                   "immediate": from the canary transaction on, inside its block
    sticky         False: the miner-signal freeze lapses when the signal drops below need
    void           "lazy": while frozen, an unmatured exit cannot be spent
                   "eager": at freeze entry every unmatured exit is voided, irreversibly
    vault_matures  pool-funded vault outputs are withdrawals above the threshold, so they
                   carry exit maturity and can be voided (plan) / are exempt (fix)
    reinstate      a voided honest exit becomes a frozen-mode claim when its owner reveals
                   the note it spent (fix)
    """

    def __init__(self, name, *, S=3, need=3, M=2, horizon=6, canary_effect="block_end",
                 sticky=False, void="lazy", vault_matures=True, reinstate=False,
                 vault_propagate=False,
                 txs_per_block=2, allow=("canary", "dep", "xfer", "wd", "large", "vault",
                                         "spend", "claim", "bundle", "halt")):
        self.name = name
        self.S, self.need, self.M, self.H = S, need, M, horizon
        self.canary_effect, self.sticky, self.void = canary_effect, sticky, void
        self.vault_matures, self.reinstate = vault_matures, reinstate
        # review R-9: the maturity is copied to the vault record and its YED; the claim
        # branch stays open (payouts locked until maturity); a freeze voids the vault and
        # its YED together.
        self.vault_propagate = vault_propagate
        self.tpb = txs_per_block
        self.allow = set(allow)
        self.invariants = [
            ("NoPoolActivityAfterCanary", lambda s: not s.bad_activity),
            ("NoBundleUnderHalt", lambda s: not s.bad_bundle),
            ("NoSpendOfExitFrozenBeforeMaturity", lambda s: not s.bad_spend),
            ("YedBackedByLiveVaults", lambda s: s.yed == sum(
                1 for (_, _, k, st, _) in s.exits if k == "vault" and st == "pend")),
            ("VaultClaimableWhenDue", lambda s: not s.claim_blocked),
        ]
        self.goals = [
            ("HonestValueNeverLockedForever",
             lambda s: all(not (o == "H" and st == "void") for (_, o, _, st, _) in s.exits)),
        ]

    def init(self):
        yield FZ(0, "", False, (0,) * self.S, False, (), 0, False, False, False, False)

    def show(self, s):
        ex = ",".join(f"[{c}:{o}{k[0]}:{st}{'!' if hit else ''}]" for (c, o, k, st, hit) in s.exits)
        return (f"h={s.h} frozen={s.frozen or '-'} halt={s.halt} sig={''.join(map(str, s.sig))} "
                f"canary={s.canary} exits={ex} yed={s.yed}")

    # --- freeze entry and exit ---
    def enter(self, s, reason, h):
        if s.frozen and (s.frozen != "signal" or reason == "signal"):
            return s
        if s.frozen == "signal":
            return s._replace(frozen=reason)
        exits = []
        yed = s.yed
        for (c, o, k, st, hit) in s.exits:
            unmatured = st == "pend" and c + self.M > h and (k != "vault" or self.vault_matures)
            if unmatured:
                if self.void == "eager":
                    st = "void"
                    if k == "vault" and self.vault_propagate:
                        yed -= 1
                hit = True
            exits.append((c, o, k, st, hit))
        return s._replace(frozen=reason, exits=tuple(exits), yed=yed)

    def apply_tx(self, s, tx, canary_pending):
        """canary_pending: a canary fired earlier in this block under block_end."""
        h = s.h
        kind = tx[0]
        after_canary = s.canary or canary_pending
        if kind == "canary":
            if s.frozen:
                return None, canary_pending
            if self.canary_effect == "immediate":
                s = self.enter(s, "canary", h)
                return s._replace(canary=True), canary_pending
            return s, True
        if kind in ("dep", "xfer", "wd", "large", "vault", "bundle"):
            if s.frozen:
                return None, canary_pending
            if kind == "bundle" and s.halt:
                return None, canary_pending
            bad = s.bad_activity or after_canary
            s = s._replace(bad_activity=bad)
            if kind == "large":
                s = s._replace(exits=s.exits + ((h, tx[1], "wd", "pend", False),))
            if kind == "vault":
                s = s._replace(exits=s.exits + ((h, "A", "vault", "pend", False),), yed=s.yed + 1)
            return s, canary_pending
        if kind == "spend":
            i = tx[1]
            c, o, k, st, hit = s.exits[i]
            if k != "wd" or st != "pend" or h < c + self.M:
                return None, canary_pending
            if self.void == "lazy" and s.frozen:
                return None, canary_pending
            ex = list(s.exits)
            ex[i] = (c, o, k, "spent", hit)
            return s._replace(exits=tuple(ex), bad_spend=s.bad_spend or hit), canary_pending
        if kind == "claim":
            i = tx[1]
            c, o, k, st, hit = s.exits[i]
            if k != "vault" or st != "pend":
                return None, canary_pending
            if self.vault_matures and not self.vault_propagate and h < c + self.M:
                return s._replace(claim_blocked=True), canary_pending
            ex = list(s.exits)
            ex[i] = (c, o, k, "spent", hit)
            return s._replace(exits=tuple(ex), yed=s.yed - 1), canary_pending
        raise ValueError(kind)

    def tx_menu(self, s):
        m = []
        for k in ("canary", "dep", "xfer", "wd", "vault", "bundle"):
            if k in self.allow:
                m.append((k,))
        if "large" in self.allow:
            m.append(("large", "H"))
        if "spend" in self.allow:
            for i, e in enumerate(s.exits):
                if e[2] == "wd" and e[3] == "pend":
                    m.append(("spend", i))
        if "claim" in self.allow:
            for i, e in enumerate(s.exits):
                if e[2] == "vault" and e[3] == "pend":
                    m.append(("claim", i))
        return m

    def next(self, s):
        # Reinstatement of a voided honest exit, while frozen (fix).
        if self.reinstate and s.frozen:
            for i, (c, o, k, st, hit) in enumerate(s.exits):
                if o == "H" and st == "void":
                    ex = list(s.exits)
                    ex[i] = (c, o, k, "claim", hit)
                    yield (f"Reinstate voided honest exit #{i} as a frozen-mode claim",
                           s._replace(exits=tuple(ex)))
        if s.h >= self.H:
            return
        for bit in (0, 1):
            for release in (False, True):
                for halt in ((False, True) if "halt" in self.allow else (False,)):
                    yield from self.blocks(s, bit, release, halt)

    def blocks(self, s, bit, release, halt):
        h = s.h
        sig = s.sig[1:] + (bit,)
        b = s._replace(sig=sig, halt=s.halt or halt)
        pre = []
        if bit:
            pre.append("halt-tag")
        if halt and not s.halt:
            pre.append("bundle-halt release")
        # coinbase: the miner signal is evaluated with this block's tag
        if sum(sig) >= self.need:
            b = self.enter(b, "signal", h)
        elif b.frozen == "signal" and not self.sticky:
            b = b._replace(frozen="")
        if release:
            if b.frozen and b.frozen != "signal":
                return
            b = self.enter(b, "release", h)
            pre.append("RELEASE freeze")
        # transactions, in block order
        seqs = [()]
        frontier = [((), b, False)]
        out = []
        for depth in range(self.tpb + 1):
            nf = []
            for seq, st, cp in frontier:
                out.append((seq, st, cp))
                if depth == self.tpb:
                    continue
                for tx in self.tx_menu(st):
                    r, cp2 = self.apply_tx(st, tx, cp)
                    if r is None:
                        continue
                    nf.append((seq + (tx,), r, cp2))
            frontier = nf
        for seq, st, cp in out:
            if cp:
                st = self.enter(st, "canary", h + 1)._replace(canary=True) \
                    if not st.frozen else st._replace(canary=True)
            st = st._replace(h=h + 1)
            label = f"Block {h}: " + ", ".join(pre + [fmt_fz(t) for t in seq] or ["(empty)"])
            yield (label, st)


def fmt_fz(t):
    return {"canary": "CANARY claimed", "dep": "deposit", "xfer": "transfer",
            "wd": "small withdrawal", "vault": "fund anonymous vault from pool (mint YED)",
            "bundle": "bundle"}.get(t[0]) or (
        f"large withdrawal by {t[1]}" if t[0] == "large" else
        f"spend exit #{t[1]}" if t[0] == "spend" else
        f"claim vault #{t[1]}" if t[0] == "claim" else str(t))


# ===================================================================================
# SafetyExtract
# ===================================================================================

class EX(NamedTuple):
    h: int
    forge_h: int          # -1 before the break
    f: int                # freeze height, -1 if not frozen
    win: tuple            # (index, gross out, immediate out, large out, deposits)
    pend: tuple           # sorted ((created_h, amount, kind)), kind "x" exit, "f" fee, "v" vault
    extracted: int        # adversary value spendable outside the pool


class SafetyExtract:
    """Rules:
    cap       "net": outflow minus deposits in the window <= K (plan: "net outflow")
              "gross": withdrawals in the window <= K (fix)
    imm       "small": a withdrawal <= tau is immediate; the large half is capped at K/2
              (plan: "half of each window is reserved for small withdrawals")
              "budget": a withdrawal is immediate only while the window's immediate
              outflow stays <= Ks; any other withdrawal, whatever its size, matures (fix)
    fee_mat   maturity of a pool-paid fee in the coinbase: CBM (coinbase maturity, plan) or
              M with voiding (fix)
    vault     pool-funded vault: a large withdrawal (plan) or immediate, non-voidable,
              inside Ks (fix)
    """

    def __init__(self, name, *, Wn=2, K=4, Ks=2, tau=1, M=3, CBM=1, phi=1, horizon=7,
                 cap="net", imm="small", fee_fix=False, vault_fix=False,
                 actions=("small", "large", "dep", "fee", "vault"), bounds=("cap",), tpb=2):
        self.name = name
        self.tpb = tpb
        self.Wn, self.K, self.Ks, self.tau, self.M = Wn, K, Ks, tau, M
        self.CBM, self.phi, self.H = CBM, phi, horizon
        self.cap, self.imm, self.fee_fix, self.vault_fix = cap, imm, fee_fix, vault_fix
        self.actions = actions
        self.invariants = []
        if "cap" in bounds:
            self.invariants.append(("ExtractionWithinCapPerWindow",
                                    lambda s: s.extracted <= self.bound_cap(s)))
        if "intent" in bounds:
            self.invariants.append(("ExtractionWithinMaturityIntent",
                                    lambda s: s.extracted <= self.bound_intent(s)))
        if "fix" in bounds:
            self.invariants.append(("ExtractionWithinStatedBound",
                                    lambda s: s.extracted <= self.bound_fix(s)))

    def init(self):
        yield EX(0, -1, -1, (0, 0, 0, 0, 0), (), 0)

    def show(self, s):
        return (f"h={s.h} forge_h={s.forge_h} freeze_h={s.f} window={s.win} pending={list(s.pend)} "
                f"extracted={s.extracted} | bounds cap={self.bound_cap(s)} "
                f"intent={self.bound_intent(s)} fixed={self.bound_fix(s)}")

    # --- the bounds -------------------------------------------------------------------
    def _end(self, s):
        return s.h if s.f < 0 else min(s.f, s.h)

    def bound_cap(self, s):
        """The caps alone: K per window touched between the break and the freeze."""
        if s.forge_h < 0:
            return 0
        return self.K * nw(s.forge_h, self._end(s), self.Wn)

    def bound_intent(self, s):
        """What exit maturity is meant to give: before maturity only the small half."""
        if s.forge_h < 0:
            return 0
        a, E = s.forge_h, self._end(s)
        Em = self._end_mat(s)
        return (self.K // 2) * nw(a, E, self.Wn) + (self.K - self.K // 2) * nw(a, Em, self.Wn)

    def _end_mat(self, s):
        # an output created at c is spendable at c + M, if c + M <= h - 1 and it was not
        # voided (c + M <= f); so c < min(h - M, f - M + 1)
        e = s.h - self.M
        if s.f >= 0:
            e = min(e, s.f - self.M + 1)
        return min(e, self._end(s))

    def bound_fix(self, s):
        """Bound(a, E) = Ks * nw(a, E) + (K - Ks) * nw(a, Em) + phi * max(0, Em - a)
        with a the break, E the freeze (or now), Em = min(E, now - M, freeze - M + 1)."""
        if s.forge_h < 0:
            return 0
        a, E = s.forge_h, self._end(s)
        Em = self._end_mat(s)
        return (self.Ks * nw(a, E, self.Wn) + (self.K - self.Ks) * nw(a, Em, self.Wn)
                + self.phi * max(0, Em - a))

    # --- transitions ------------------------------------------------------------------
    def next(self, s):
        if s.h >= self.H:
            return
        for freeze in ((False, True) if (s.f < 0 and s.forge_h >= 0) else (False,)):
            yield from self.block(s, freeze)

    def block(self, s, freeze):
        h = s.h
        st = s
        idx = h // self.Wn
        if st.win[0] != idx:
            st = st._replace(win=(idx, 0, 0, 0, 0))
        pre = []
        if freeze:
            st = st._replace(f=h)
            pre.append("FREEZE")
            # void unmatured exits and (fix) unmatured fees; never vaults under the fix
            st = st._replace(pend=tuple(p for p in st.pend if not (
                p[0] + (self.M if p[2] != "f" or self.fee_fix else self.CBM) > h
                and (p[2] != "v" or not self.vault_fix))))
        # matured outputs are spent by the adversary at the start of the block
        keep, gain = [], 0
        for p in st.pend:
            mat = self.CBM if (p[2] == "f" and not self.fee_fix) else self.M
            if p[2] == "v" and self.vault_fix:
                mat = 0
            if p[0] + mat <= h:
                gain += p[1]
            else:
                keep.append(p)
        st = st._replace(pend=tuple(keep), extracted=st.extracted + gain)
        if gain:
            pre.append(f"spend matured outputs +{gain}")
        menu = []
        if st.forge_h < 0:
            menu.append(("forge",))
        if st.f < 0:
            if True:
                for a in self.actions:
                    if a == "dep":
                        menu.append(("dep",))
                    elif a == "small":
                        menu.append(("small",))
                    elif a == "large":
                        menu.append(("large",))
                    elif a == "vault":
                        menu.append(("vault",))
                    elif a == "fee":
                        menu.append(("fee",))
        seqs = [((), st)]
        results = [((), st)]
        for _ in range(self.tpb):
            nxt = []
            for seq, cur in seqs:
                for tx in menu:
                    if tx[0] == "forge" and cur.forge_h >= 0:
                        continue
                    if tx[0] != "forge" and cur.forge_h < 0:
                        continue
                    r = self.apply(cur, tx, h)
                    if r is not None:
                        nxt.append((seq + (tx,), r))
            seqs = nxt
            results.extend(nxt)
        for seq, cur in results:
            label = f"Block {h}: " + ", ".join(pre + [fmt_ex(t) for t in seq] or ["(empty)"])
            yield (label, cur._replace(h=h + 1))

    def room(self, win, amount):
        idx, out, imm, large, dep = win
        if self.cap == "net":
            return out - dep + amount <= self.K
        return out + amount <= self.K

    def apply(self, s, tx, h):
        k = tx[0]
        idx, out, imm, large, dep = s.win
        if k == "forge":
            return s._replace(forge_h=h)
        if k == "dep":
            return s._replace(win=(idx, out, imm, large, dep + 2))
        if k == "fee":
            # the adversary mines a block of its own transfers, fees paid from forged notes
            if any(p[0] == h and p[2] == "f" for p in s.pend):
                return None
            return s._replace(pend=tuple(sorted(s.pend + ((h, self.phi, "f"),))))
        amount = {"small": self.tau, "large": 2 * self.tau, "vault": 2 * self.tau}[k]
        if not self.room(s.win, amount):
            return None
        if k == "vault" and self.vault_fix:
            # fix: vault funding is immediate and never voided, inside the immediate budget
            if imm + amount > self.Ks:
                return None
            return s._replace(win=(idx, out + amount, imm + amount, large, dep),
                              pend=tuple(sorted(s.pend + ((h, amount, "v"),))))
        if self.imm == "small":
            if amount <= self.tau:
                return s._replace(win=(idx, out + amount, imm + amount, large, dep),
                                  extracted=s.extracted + amount)
            if large + amount > self.K // 2:
                return None
            kind = "v" if k == "vault" else "x"
            return s._replace(win=(idx, out + amount, imm, large + amount, dep),
                              pend=tuple(sorted(s.pend + ((h, amount, kind),))))
        # fix: immediate budget
        if amount <= self.tau and imm + amount <= self.Ks:
            return s._replace(win=(idx, out + amount, imm + amount, large, dep),
                              extracted=s.extracted + amount)
        return s._replace(win=(idx, out + amount, imm, large + amount, dep),
                          pend=tuple(sorted(s.pend + ((h, amount, "x"),))))


def fmt_ex(t):
    return {"forge": "BREAK: forged notes appear in the pool",
            "dep": "honest deposit 2", "small": "adversary small withdrawal 1",
            "large": "adversary large withdrawal 2 (maturing)",
            "vault": "adversary funds a vault with 2 from the pool",
            "fee": "adversary mines a block of its own transfers (fees from forged notes)"}[t[0]]


# ===================================================================================
# SafetyStarve
# ===================================================================================

class SV(NamedTuple):
    h: int
    win: tuple            # (index, gross out, immediate out, large out, deposits)
    adv_in: int           # attacker capital inside the pool (real-money attacker)
    adv_out: int          # attacker capital outside, spendable
    locked: tuple         # attacker exits maturing: (created_h, amount)
    honest: str           # "in" | "out" (immediate) | "maturing"


class SafetyStarve:
    """Each block the attacker's transactions come first (the miner orders the block), then
    the honest holder tries to withdraw 1. attacker: "forger" (unlimited forged value) or
    "money" (real capital C, which it can cycle: withdraw, then deposit again)."""

    def __init__(self, name, *, Wn=2, K=4, Ks=2, tau=1, M=3, horizon=6, cap="net",
                 imm="small", attacker="forger", C=1, adv_txs=3):
        self.name = name
        self.Wn, self.K, self.Ks, self.tau, self.M, self.H = Wn, K, Ks, tau, M, horizon
        self.cap, self.imm, self.attacker, self.C, self.adv_txs = cap, imm, attacker, C, adv_txs
        self.invariants = [("HonestSmallWithdrawalNotStarved",
                            lambda s: s.h < self.H or s.honest != "in")]

    def init(self):
        yield SV(0, (0, 0, 0, 0, 0), self.C, 0, (), "in")

    def show(self, s):
        return (f"h={s.h} window={s.win} attacker in-pool={s.adv_in} outside={s.adv_out} "
                f"maturing={list(s.locked)} honest={s.honest}")

    def withdraw(self, win, amount):
        """Returns (win', immediate?) or None if the cap refuses it."""
        idx, out, imm, large, dep = win
        tot_ok = (out - dep + amount <= self.K) if self.cap == "net" else (out + amount <= self.K)
        if not tot_ok:
            return None
        if self.imm == "small":
            if amount <= self.tau:
                return (idx, out + amount, imm + amount, large, dep), True
            if large + amount > self.K // 2:
                return None
            return (idx, out + amount, imm, large + amount, dep), False
        if amount <= self.tau and imm + amount <= self.Ks:
            return (idx, out + amount, imm + amount, large, dep), True
        return (idx, out + amount, imm, large + amount, dep), False

    def next(self, s):
        if s.h >= self.H:
            return
        h = s.h
        idx = h // self.Wn
        st = s
        if st.win[0] != idx:
            st = st._replace(win=(idx, 0, 0, 0, 0))
        # matured attacker exits come back to the attacker
        back = sum(a for (c, a) in st.locked if c + self.M <= h)
        st = st._replace(locked=tuple(x for x in st.locked if x[0] + self.M > h),
                         adv_out=st.adv_out + back)
        frontier = [((), st)]
        allseq = [((), st)]
        for _ in range(self.adv_txs):
            nxt = []
            for seq, cur in frontier:
                for tx in ("small", "large", "dep"):
                    r = self.adv(cur, tx, h)
                    if r is not None:
                        nxt.append((seq + (tx,), r))
            frontier = nxt
            allseq.extend(nxt)
        seen = set()
        for seq, cur in allseq:
            if cur.honest == "in":
                r = self.withdraw(cur.win, self.tau)
                if r is not None:
                    win, immediate = r
                    cur = cur._replace(win=win, honest="out" if immediate else "maturing")
                    seq = seq + ("HONEST",)
                else:
                    seq = seq + ("honest-refused",)
            nxt = cur._replace(h=h + 1)
            if nxt in seen:
                continue
            seen.add(nxt)
            yield (f"Block {h}: " + ", ".join(seq or ("(empty)",)), nxt)

    def adv(self, s, tx, h):
        if tx == "dep":
            if self.attacker == "forger" or s.adv_out < self.tau:
                return None
            idx, out, imm, large, dep = s.win
            return s._replace(adv_out=s.adv_out - self.tau, adv_in=s.adv_in + self.tau,
                              win=(idx, out, imm, large, dep + self.tau))
        amount = self.tau if tx == "small" else 2 * self.tau
        if self.attacker == "money" and s.adv_in < amount:
            return None
        r = self.withdraw(s.win, amount)
        if r is None:
            return None
        win, immediate = r
        s = s._replace(win=win)
        if self.attacker == "money":
            s = s._replace(adv_in=s.adv_in - amount)
            if immediate:
                s = s._replace(adv_out=s.adv_out + amount)
            else:
                s = s._replace(locked=s.locked + ((h, amount),))
        return s


# ===================================================================================
# The ratchet
# ===================================================================================

def cap_float(h, C0, P, h0, Cmax):
    """The plan's formula as an implementer would write it, in double precision."""
    return min(Cmax, math.floor(C0 * 2.0 ** ((h - h0) / P)))


def cap_exact_floor(h, C0, P, h0, Cmax, prec=60):
    """floor(C0 * 2^((h-h0)/P)) computed with exact integer arithmetic (reference only:
    an integer P-th root, far too costly for consensus at P = 103,680)."""
    from decimal import Decimal, getcontext
    getcontext().prec = prec
    x = Decimal(C0) * (Decimal(2) ** (Decimal(h - h0) / Decimal(P)))
    return min(Cmax, int(x))


def cap_step(h, C0, P, h0, Cmax):
    """Doubling once per period: the step a squatter waits for."""
    return min(Cmax, C0 << ((h - h0) // P))


def cap_linear(h, C0, P, h0, Cmax):
    """The replacement: exact doubling at period boundaries, linear in between, integers only.
    cap = X + floor(X * r / P), X = C0 * 2^q, q = (h-h0) div P, r = (h-h0) mod P."""
    if h <= h0:
        return min(Cmax, C0)
    q, r = divmod(h - h0, P)
    if q >= 128:
        return Cmax
    X = C0 << q
    return min(Cmax, X + (X * r) // P)


def ratchet_props(capf, C0, P, h0, Cmax, hmax, frozen_at=None):
    """Monotone; never above Cmax; equal to C0 * 2^k at h0 + kP (until Cmax); per-block rise
    never above ceil(cap(h) / P) + 1, so no single block opens a step for a squatter; and it
    stops rising for good once the canary fires."""
    prev = None
    worst = None
    for h in range(h0, hmax):
        c = capf(h if frozen_at is None or h < frozen_at else frozen_at, C0, P, h0, Cmax)
        if c > Cmax:
            return False, f"cap({h}) = {c} > Cmax"
        if (frozen_at is None or h <= frozen_at) and (h - h0) % P == 0 and (C0 << ((h - h0) // P)) <= Cmax and c != C0 << ((h - h0) // P):
            return False, f"cap({h}) = {c} != C0*2^{(h - h0) // P}"
        if prev is not None:
            if c < prev:
                return False, f"cap({h}) = {c} < cap({h - 1}) = {prev}"
            rise = c - prev
            allowed = -(-prev // P) + 1
            if rise > allowed:
                return False, (f"per-block rise {rise} at h={h} exceeds ceil(cap/P)+1 = {allowed}"
                               f" (a step a squatter can take in one block)")
            if frozen_at is not None and h > frozen_at and c != prev:
                return False, f"cap rose after the canary at h={h}"
        prev = c
    return True, "monotone, exact at period boundaries, per-block rise <= ceil(cap/P)+1, frozen after canary"


def float_disagreements(C0, P, h0, Cmax, hmax, step=1):
    """Heights where the double-precision formula differs from the exact floor."""
    bad = []
    for h in range(h0, hmax, step):
        a = cap_float(h, C0, P, h0, Cmax)
        b = cap_exact_floor(h, C0, P, h0, Cmax)
        if a != b:
            bad.append((h, a, b))
    return bad


def functional_checks():
    out = r34_checks()
    # scaled: P = 16 blocks, two orders of C0
    for (C0, P, Cmax) in ((100, 16, 1600), (7, 16, 10_000)):
        ok, msg = ratchet_props(cap_step, C0, P, 0, Cmax, 6 * P)
        out.append((f"ratchet/plan-step C0={C0} P={P} (S-7, expected to fail)", not ok,
                    "counterexample: " + msg if not ok else "UNEXPECTED: " + msg))
        ok, msg = ratchet_props(cap_linear, C0, P, 0, Cmax, 6 * P)
        out.append((f"ratchet/fixed-linear C0={C0} P={P}", ok, msg))
        ok, msg = ratchet_props(cap_linear, C0, P, 0, Cmax, 6 * P, frozen_at=2 * P + 5)
        out.append((f"ratchet/fixed-linear frozen at canary C0={C0} P={P}", ok, msg))
    # mainnet-like: C0 = 0.1% of 21M YEC in zatoshi, P = 3 months of 75 s blocks
    C0 = 21_000_000 * 100_000_000 // 1000
    P = 103_680
    Cmax = C0 * 64
    ok, msg = ratchet_props(cap_linear, C0, P, 0, Cmax, 3 * P)
    out.append((f"ratchet/fixed-linear mainnet-like C0={C0} P={P} (3 periods)", ok, msg))
    bad = float_disagreements(C0, P, 0, Cmax, 2 * P, step=7)
    out.append(("ratchet/plan-float vs exact floor, mainnet-like, every 7th height of 2 periods "
                "(S-7, expected to disagree)", bool(bad),
                (f"{len(bad)} heights differ, first {bad[:3]}" if bad else
                 "no disagreement found in the sampled heights")))
    return out


# ===================================================================================
# SafetyPause (review R-8): the miner signal pauses the pool instead of freezing it
# ===================================================================================

class PZ(NamedTuple):
    h: int
    sig: tuple
    frozen: bool          # frozen mode, by canary or release
    pause_end: int        # first height not paused; -1 when no pause has started
    cool_end: int         # first height at which the signal may pause again
    exits: tuple          # (created_h, status, hit_by_signal)
    bad: bool             # a deposit/transfer/withdrawal accepted while paused or frozen
    voided_by_signal: bool


class SafetyPause:
    """mode "freeze": the plan, the signal enters frozen mode (voids unmatured exits).
    mode "pause": the review's R-8, the signal pauses for Lp blocks unless renewed, with a
    cool-down Lc after it ends; exits are delayed, not voided; canary/release still freeze."""

    def __init__(self, name, *, mode="pause", S=3, need=3, M=2, Lp=2, Lc=3, horizon=7):
        self.name = name
        self.mode, self.S, self.need, self.M, self.Lp, self.Lc, self.H = mode, S, need, M, Lp, Lc, horizon
        self.invariants = [
            ("SignalAloneNeverVoidsAnExit", lambda s: not s.voided_by_signal),
            ("NoPoolActivityWhilePausedOrFrozen", lambda s: not s.bad),
            ("PauseEndsUnlessRenewed", lambda s: s.pause_end < 0 or s.pause_end - s.h <= self.Lp),
        ]
        self.goals = [("HonestValueNeverLockedForever",
                       lambda s: all(st != "void" for (_, st, _) in s.exits))]

    def init(self):
        yield PZ(0, (0,) * self.S, False, -1, 0, (), False, False)

    def show(self, s):
        return (f"h={s.h} sig={''.join(map(str, s.sig))} frozen={s.frozen} pause_end={s.pause_end} "
                f"cool_end={s.cool_end} exits={list(s.exits)}")

    def paused(self, s, h):
        return s.pause_end > h

    def next(self, s):
        if s.h >= self.H:
            # after the horizon only exits can still mature and be spent
            for i, (c, st, hit) in enumerate(s.exits):
                if st == "pend" and not s.frozen:
                    ex = list(s.exits); ex[i] = (c, "spent", hit)
                    yield (f"(later) spend exit #{i}", s._replace(exits=tuple(ex)))
            return
        h = s.h
        for bit in (0, 1):
            for canary in (False, True):
                b = s._replace(sig=s.sig[1:] + (bit,))
                if sum(b.sig) >= self.need and not b.frozen:
                    if self.mode == "freeze":
                        ex = tuple((c, "void" if st == "pend" and c + self.M > h else st,
                                    hit or (st == "pend" and c + self.M > h)) for (c, st, hit) in b.exits)
                        b = b._replace(frozen=True, exits=ex,
                                       voided_by_signal=b.voided_by_signal or any(
                                           st == "pend" and c + self.M > h for (c, st, _) in s.exits))
                    elif self.paused(b, h):
                        b = b._replace(pause_end=h + self.Lp)          # renewed
                    elif h >= b.cool_end:
                        b = b._replace(pause_end=h + self.Lp, cool_end=h + self.Lp + self.Lc)
                if canary and not b.frozen:
                    # voided by the canary; the reinstatement fix (S-3) makes it a claim
                    ex = tuple((c, "claim" if st == "pend" and c + self.M > h else st, hit)
                               for (c, st, hit) in b.exits)
                    b = b._replace(frozen=True, exits=ex)
                blocked = b.frozen or self.paused(b, h)
                for tx in ("none", "large", "dep", "spend0", "spend1"):
                    t = b
                    if tx in ("large", "dep"):
                        if blocked:
                            t = t._replace(bad=True) if False else None
                            if t is None:
                                continue
                        if tx == "large":
                            if len(t.exits) >= 2:
                                continue
                            t = t._replace(exits=t.exits + ((h, "pend", False),))
                    elif tx.startswith("spend"):
                        i = int(tx[-1])
                        if i >= len(t.exits):
                            continue
                        c, st, hit = t.exits[i]
                        if st != "pend" or h < c + self.M:
                            continue
                        if self.mode == "pause" and self.paused(t, h):
                            continue                                  # delayed, not voided
                        ex = list(t.exits); ex[i] = (c, "spent", hit)
                        t = t._replace(exits=tuple(ex))
                    label = (f"Block {h}: tag={bit}" + (" CANARY" if canary else "")
                             + ("" if tx == "none" else f" {tx}"))
                    yield (label, t._replace(h=h + 1))


# ===================================================================================
# SafetyPauseClock (finding P-1): does the maturity clock run during a pause?
# ===================================================================================

class PC(NamedTuple):
    h: int
    paused_until: int
    cool_until: int
    renewed: int
    exit: tuple           # (created_h, unpaused_age, status) or ()
    released: bool        # a release (or canary) has frozen the pool
    early_spend: bool     # spent with fewer than M unpaused blocks of maturity


class SafetyPauseClock:
    """An exit is created; miners may pause the pool (Lp blocks, one renewal, cool-down Lc);
    a release may freeze the pool at any time, voiding an unmatured exit. clock_stops:
    maturity counts only unpaused blocks (fix) or all blocks (R-8 as proposed)."""

    def __init__(self, name, *, clock_stops=False, M=3, Lp=3, Lc=3, horizon=12, release=True):
        self.name = name
        self.clock_stops, self.M, self.Lp, self.Lc, self.H = clock_stops, M, Lp, Lc, horizon
        self.release = release
        self.invariants = [("SpendNeedsMUnpausedBlocks", lambda s: not s.early_spend)]
        self.goals = [("ExitEventuallySpendableOrVoided",
                       lambda s: not s.exit or s.exit[2] in ("spent", "void"))]

    def init(self):
        yield PC(0, 0, 0, 0, (), False, False)

    def show(self, s):
        return (f"h={s.h} paused_until={s.paused_until} cool_until={s.cool_until} "
                f"exit={s.exit} released={s.released}")

    def mature(self, s):
        c, age, st = s.exit
        return age >= self.M if self.clock_stops else s.h >= c + self.M

    def next(self, s):
        h = s.h
        paused = s.paused_until > h
        if s.exit and s.exit[2] == "pend" and not paused and self.mature(s):
            c, age, st = s.exit
            yield ("spend the matured exit",
                   s._replace(exit=(c, age, "spent"), early_spend=s.early_spend or age < self.M))
        if self.release and not s.released and s.exit and s.exit[2] == "pend":
            c, age, st = s.exit
            yield ("RELEASE freezes the pool", s._replace(
                released=True, exit=(c, age, "void" if not self.mature(s) else st)))
        if h >= self.H + 2 * self.Lp + self.M:
            return
        opts = [("block", s)]
        if h >= self.H:
            pass  # after the horizon only empty blocks: time passes
        elif not s.exit and not paused:
            opts.append(("block: large withdrawal (exit created)", s._replace(exit=(h, 0, "pend"))))
        if h < self.H and not paused and h >= s.cool_until:
            opts.append(("block: miner signal starts a pause",
                         s._replace(paused_until=h + self.Lp, cool_until=h + self.Lp + self.Lc)))
        if h < self.H and paused and s.renewed < 1:
            opts.append(("block: pause renewed",
                         s._replace(paused_until=h + self.Lp, cool_until=h + self.Lp + self.Lc,
                                    renewed=s.renewed + 1)))
        for label, t in opts:
            p2 = t.paused_until > h
            ex = t.exit
            if ex and ex[2] == "pend" and not p2 and ex[0] < h:
                ex = (ex[0], ex[1] + 1, ex[2])
            elif ex and ex[2] == "pend" and not p2 and ex[0] == h:
                ex = (ex[0], ex[1] + 1, ex[2])
            yield (f"{label} (h={h})", t._replace(h=h + 1, exit=ex))


# ===================================================================================
# SafetyQueue (review R-16): over-cap withdrawals queue FIFO; the "old" bit
# ===================================================================================

class QS(NamedTuple):
    h: int
    win: tuple            # (index, used of the reserved half, used of the open half)
    adv_old: int
    adv_new: int
    adv_out: int
    q: tuple              # FIFO of (owner, amount)
    honest: str           # "in" | "queued" | "out" | "claim"
    frozen: bool
    paid_after_freeze: bool


class SafetyQueue:
    """Per window, K/2 reserved for withdrawals whose notes are "old" (the R-16 bit), K/2
    open. Over-cap withdrawals enter a FIFO queue served at the start of each block.
    void_queue: at a freeze the queue is voided (honest entries become claims)."""

    def __init__(self, name, *, Wn=2, K=4, attacker="money", C=1, horizon=6, old_bit=True,
                 queue=True, void_queue=True, freeze=False, adv_txs=3):
        self.name = name
        self.Wn, self.K, self.attacker, self.C, self.H = Wn, K, attacker, C, horizon
        self.old_bit, self.queue, self.void_queue, self.freeze = old_bit, queue, void_queue, freeze
        self.adv_txs = adv_txs
        self.invariants = [
            ("HonestWithdrawalPaidByHorizon",
             lambda s: s.h < self.H or s.honest in ("out", "claim") or s.frozen),
            ("NothingQueuedIsPaidAfterFreeze", lambda s: not s.paid_after_freeze),
        ]

    def init(self):
        yield QS(0, (0, 0, 0), self.C, 0, 0, (), "in", False, False)

    def show(self, s):
        return (f"h={s.h} window={s.win} attacker old={s.adv_old} new={s.adv_new} out={s.adv_out} "
                f"queue={list(s.q)} honest={s.honest} frozen={s.frozen}")

    def take(self, win, amount, old):
        idx, res, opn = win
        half = self.K // 2
        if old and self.old_bit and res + amount <= half:
            return (idx, res + amount, opn)
        if opn + amount <= (self.K - half if self.old_bit else self.K) and (self.old_bit or res + opn + amount <= self.K):
            return (idx, res, opn + amount)
        return None

    def next(self, s):
        if s.h >= self.H:
            return
        h = s.h
        idx = h // self.Wn
        for frz in ((False, True) if (self.freeze and not s.frozen) else (False,)):
            st = s
            if st.win[0] != idx:
                st = st._replace(win=(idx, 0, 0))
            pre = []
            if frz:
                st = st._replace(frozen=True)
                pre.append("FREEZE")
                if self.void_queue:
                    st = st._replace(q=(), honest="claim" if st.honest == "queued" else st.honest)
            # serve the queue
            q = list(st.q)
            while q:
                o, a = q[0]
                w = self.take(st.win, a, False)
                if w is None:
                    break
                q.pop(0)
                st = st._replace(win=w)
                if st.frozen and o == "A":
                    st = st._replace(paid_after_freeze=True)
                if o == "H":
                    st = st._replace(honest="out")
                else:
                    st = st._replace(adv_out=st.adv_out + a)
            st = st._replace(q=tuple(q))
            frontier = [((), st)]
            allseq = [((), st)]
            for _ in range(self.adv_txs):
                nxt = []
                for seq, cur in frontier:
                    for tx in ("old", "new", "dep"):
                        r = self.adv(cur, tx)
                        if r is not None:
                            nxt.append((seq + (tx,), r))
                frontier = nxt
                allseq.extend(nxt)
            seen = set()
            for seq, cur in allseq:
                if cur.honest == "in" and not cur.frozen:
                    w = self.take(cur.win, 1, True)
                    if w is not None:
                        cur = cur._replace(win=w, honest="out"); seq += ("HONEST paid",)
                    elif self.queue:
                        cur = cur._replace(q=cur.q + (("H", 1),), honest="queued"); seq += ("HONEST queued",)
                    else:
                        seq += ("honest refused",)
                nxt = cur._replace(h=h + 1)
                if nxt in seen:
                    continue
                seen.add(nxt)
                yield (f"Block {h}: " + ", ".join(pre + list(seq) or ["(empty)"]), nxt)

    def adv(self, s, tx):
        if s.frozen:
            return None
        forger = self.attacker == "forger"
        if tx == "dep":
            if forger or s.adv_out < 1:
                return None
            return s._replace(adv_out=s.adv_out - 1, adv_new=s.adv_new + 1)
        old = tx == "old"
        if not forger:
            if old and s.adv_old < 1:
                return None
            if not old and s.adv_new < 1:
                return None
        w = self.take(s.win, 1, old)
        s2 = s
        if not forger:
            s2 = s2._replace(adv_old=s.adv_old - old, adv_new=s.adv_new - (not old))
        if w is not None:
            return s2._replace(win=w, adv_out=s2.adv_out + 1)
        if self.queue:
            return s2._replace(q=s2.q + (("A", 1),))
        return None


# ===================================================================================
# Maturity doubling (review R-34)
# ===================================================================================

def maturity_delay(days_over, M=1152, rule="repeat", cap=2):
    """The plan: "the delay doubles while the trailing day's net outflow exceeds 5%".
    "repeat": doubles again for every day the condition holds; "capped": at most cap x M."""
    if rule == "repeat":
        return M * (2 ** days_over)
    return M * min(cap, 2 ** min(days_over, 1))


def r34_checks():
    out = []
    worst = maturity_delay(30, rule="repeat")
    out.append(("maturity/plan repeated doubling, 30 days over 5% (R-34, expected unbounded)",
                worst > 2 * 1152, f"delay after 30 days = {worst} blocks (unbounded in the days over)"))
    worst = max(maturity_delay(d, rule="capped") for d in range(0, 365))
    out.append(("maturity/fixed capped at 2x", worst <= 2304, f"max delay over a year = {worst} blocks"))
    return out


# ===================================================================================

CONFIGS = [
    # S-1: canary takes effect at block end; frozen mode by miner signal lapses; voiding lazy.
    dict(name="safety/freeze plan-canary-at-block-end (S-1)",
         model=lambda: SafetyFreeze("safety/freeze plan-canary-at-block-end",
                                    canary_effect="block_end", sticky=True, void="eager",
                                    vault_matures=False, reinstate=True,
                                    allow=("canary", "dep", "xfer", "wd")),
         expect={"NoPoolActivityAfterCanary"}),
    dict(name="safety/freeze plan-signal-lapses (S-2)",
         model=lambda: SafetyFreeze("safety/freeze plan-signal-lapses",
                                    canary_effect="immediate", sticky=False, void="lazy",
                                    vault_matures=False, reinstate=True,
                                    allow=("large", "spend")),
         expect={"NoSpendOfExitFrozenBeforeMaturity"}),
    dict(name="safety/freeze plan-voided-honest-exit (S-3)",
         model=lambda: SafetyFreeze("safety/freeze plan-voided-honest-exit",
                                    canary_effect="immediate", sticky=True, void="eager",
                                    vault_matures=False, reinstate=False,
                                    allow=("canary", "large", "spend")),
         expect={"HonestValueNeverLockedForever"}),
    dict(name="safety/freeze plan-vault-maturity (S-4)",
         model=lambda: SafetyFreeze("safety/freeze plan-vault-maturity",
                                    canary_effect="immediate", sticky=True, void="eager",
                                    vault_matures=True, reinstate=True,
                                    allow=("canary", "vault", "claim")),
         expect={"YedBackedByLiveVaults", "VaultClaimableWhenDue"}),
] + [
    dict(name=f"safety/freeze fixed-{tag}",
         model=(lambda tag=tag, allow=allow, hz=hz: SafetyFreeze(
             f"safety/freeze fixed-{tag}", canary_effect="immediate", sticky=True,
             void="eager", vault_matures=False, reinstate=True, horizon=hz, allow=allow)),
         expect=set())
    for tag, allow, hz in (
        ("canary", ("canary", "dep", "xfer", "wd"), 6),
        ("signal", ("large", "spend"), 6),
        ("voided", ("canary", "large", "spend"), 6),
        ("vault-exempt", ("canary", "vault", "claim"), 6),
        ("all", ("canary", "dep", "large", "vault", "spend", "claim", "bundle", "halt"), 4),
    )
] + [
    dict(name="safety/freeze review-fix R-9 (vault maturity propagates)",
         model=lambda: SafetyFreeze("safety/freeze r9", canary_effect="immediate", sticky=True,
                                    void="eager", vault_matures=True, vault_propagate=True,
                                    reinstate=True, allow=("canary", "vault", "claim")),
         expect=set()),
    # S-5: extraction. Each plan configuration isolates one cause.
    dict(name="safety/extract plan-split-defeats-maturity (S-5a)",
         model=lambda: SafetyExtract("safety/extract plan-split", cap="gross", imm="small",
                                     actions=("small", "large"), bounds=("intent",)),
         expect={"ExtractionWithinMaturityIntent"}),
    dict(name="safety/extract plan-net-cap (S-5b)",
         model=lambda: SafetyExtract("safety/extract plan-net", cap="net", imm="small",
                                     actions=("small", "dep"), bounds=("cap",), tpb=3),
         expect={"ExtractionWithinCapPerWindow"}),
    dict(name="safety/extract plan-fees-uncapped (S-5c)",
         model=lambda: SafetyExtract("safety/extract plan-fees", cap="gross", imm="small",
                                     actions=("small", "large", "fee"), bounds=("cap",)),
         expect={"ExtractionWithinCapPerWindow"}),
    dict(name="safety/extract fixed",
         model=lambda: SafetyExtract("safety/extract fixed", cap="gross", imm="budget",
                                     fee_fix=True, vault_fix=False,
                                     actions=("small", "large", "dep", "fee", "vault"),
                                     bounds=("fix",)),
         expect=set()),
    # S-6: starvation of honest small withdrawals.
    dict(name="safety/starve plan-forger-fills-small-half (S-6)",
         model=lambda: SafetyStarve("safety/starve plan-forger", cap="net", imm="small",
                                    attacker="forger"),
         expect={"HonestSmallWithdrawalNotStarved"}),
    dict(name="safety/starve plan-money-attacker",
         model=lambda: SafetyStarve("safety/starve plan-money", cap="net", imm="small",
                                    attacker="money", C=2, adv_txs=5),
         expect=set()),
    dict(name="safety/starve fixed-money-attacker (C < K - Ks)",
         model=lambda: SafetyStarve("safety/starve fixed-money", cap="gross", imm="budget",
                                    attacker="money", C=1, adv_txs=5),
         expect=set()),
    dict(name="safety/starve fixed-forger (residual: answered by the freeze)",
         model=lambda: SafetyStarve("safety/starve fixed-forger", cap="gross", imm="budget",
                                    attacker="forger"),
         expect={"HonestSmallWithdrawalNotStarved"}),
    # R-8: the miner signal as frozen mode (plan) versus a pause (review).
    dict(name="safety/pause plan-signal-freezes (R-8)",
         model=lambda: SafetyPause("safety/pause plan", mode="freeze"),
         expect={"SignalAloneNeverVoidsAnExit", "HonestValueNeverLockedForever"}),
    dict(name="safety/pause review-fix",
         model=lambda: SafetyPause("safety/pause review-fix", mode="pause"),
         expect=set()),
    # R-16: FIFO queue and the old bit.
    dict(name="safety/queue review-fix money attacker C=1",
         model=lambda: SafetyQueue("safety/queue money", attacker="money", C=1),
         expect=set()),
    dict(name="safety/queue review-fix, queue not voided at freeze (Q-1)",
         model=lambda: SafetyQueue("safety/queue no-void", attacker="forger", freeze=True,
                                   void_queue=False),
         expect={"NothingQueuedIsPaidAfterFreeze"}),
    dict(name="safety/queue fixed, queue voided at freeze, forger",
         model=lambda: SafetyQueue("safety/queue fixed-forger", attacker="forger", freeze=True,
                                   void_queue=True),
         expect=set()),
    dict(name="safety/queue review-fix forger, no freeze: FIFO bounds the honest delay",
         model=lambda: SafetyQueue("safety/queue forger", attacker="forger", freeze=False,
                                   adv_txs=5, horizon=6),
         expect=set()),
    # P-1: the maturity clock during a pause.
    dict(name="safety/pause-clock review-fix R-8, clock runs during a pause (P-1)",
         model=lambda: SafetyPauseClock("safety/pause-clock runs", clock_stops=False),
         expect={"SpendNeedsMUnpausedBlocks"}),
    dict(name="safety/pause-clock fixed, maturity counts unpaused blocks",
         model=lambda: SafetyPauseClock("safety/pause-clock stops", clock_stops=True),
         expect=set()),
]
