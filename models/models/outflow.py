"""Outflow: spec 0.3 §13.3.5 with K and Ks as fractions of cap(h) read at the window's first
height (SPEC-83), the over-cap queue, maturity and voiding, and the hash-only exit's released
claims (§13.1.3 X8, §13.3.2, §13.3.5 "every released exit claim counts to G").

A forger has broken both proof systems at a height it chooses. It then holds forged notes whose
openings it knows, so it can both withdraw them by proof and exit them by hash-only reveals.
Per block it makes up to TPB moves: a small withdrawal (tau), a large one (2 tau), or the
release of an exit claim of value 1 or 2. Honest deposits change nothing here: K depends on
the height alone. A freeze comes at a height the forger does not control. Maturing outputs are
spent by the forger as soon as they mature; a freeze voids the unmatured ones and the queue.

Exit variants:
  exit="spec"   a released claim counts to G and is paid (the reading of §13.1.3 X8 "its payout
                becomes final" with §13.3.5, which classifies "a withdrawal" only)
  exit="wd"     a released claim is a withdrawal of its value at its release (the fix):
                queued, immediate or maturing by §13.3.5, voided at a freeze
The bound checked is the S-5 bound summed per window, with each window's own K and Ks:
  sum over windows w touched by [a, E) of Ks(w) + sum over windows touched by [a, Em) of
  (K(w) - Ks(w)), Em = min(E, now - M, freeze - M + 1)
and, as a second invariant where named, the text's form with one K and Ks (those of the break
window), which a rising cap breaks.
"""

from typing import NamedTuple


class OF(NamedTuple):
    h: int
    forge_h: int
    f: int
    win: tuple        # (index, G, I)
    pend: tuple       # sorted (created_h, amount)
    queue: tuple      # amounts, FIFO
    extracted: int


class Outflow:
    def __init__(self, name, *, caps=(8, 8, 12, 12, 16, 16, 20, 20), Wn=2, kfrac=4, ksfrac=2,
                 tau=1, M=2, horizon=6, tpb=2, exit="wd", moves=("small", "large", "exit1", "exit2"),
                 bounds=("sum",), xcap=False):
        self.name = name
        self.caps, self.Wn, self.kfrac, self.ksfrac = caps, Wn, kfrac, ksfrac
        self.tau, self.M, self.H, self.tpb, self.exit, self.moves = tau, M, horizon, tpb, exit, moves
        self.xcap = xcap
        self.invariants = [("QueueEntryServable", lambda s: all(a <= self.K(s.win[0]) for a in s.queue))]
        if "sum" in bounds:
            self.invariants.append(("ExtractionWithinPerWindowBound",
                                    lambda s: s.extracted <= self.bound(s, False)))
        if "breakK" in bounds:
            self.invariants.append(("ExtractionWithinBoundAtBreakWindowK",
                                    lambda s: s.extracted <= self.bound(s, True)))

    def K(self, w):
        return self.caps[w * self.Wn] // self.kfrac

    def Ks(self, w):
        return self.K(w) // self.ksfrac

    def init(self):
        yield OF(0, -1, -1, (0, 0, 0), (), (), 0)

    def show(self, s):
        return (f"h={s.h} break={s.forge_h} freeze={s.f} window(idx,G,I)={s.win} "
                f"K={self.K(s.win[0])} Ks={self.Ks(s.win[0])} maturing={list(s.pend)} "
                f"queue={list(s.queue)} extracted={s.extracted} bound={self.bound(s, False)}")

    def bound(self, s, at_break):
        if s.forge_h < 0:
            return 0
        a = s.forge_h
        E = s.h if s.f < 0 else min(s.f, s.h)
        Em = s.h - self.M
        if s.f >= 0:
            Em = min(Em, s.f - self.M + 1)
        Em = min(Em, E)
        wa = a // self.Wn

        def ws(b):
            return range(wa, (b - 1) // self.Wn + 1) if b > a else range(0)
        if at_break:
            return self.Ks(wa) * len(ws(E)) + (self.K(wa) - self.Ks(wa)) * len(ws(Em))
        return sum(self.Ks(w) for w in ws(E)) + sum(self.K(w) - self.Ks(w) for w in ws(Em))

    def next(self, s):
        if s.h >= self.H:
            return
        for freeze in ((False, True) if (s.f < 0 and s.forge_h >= 0) else (False,)):
            yield from self.block(s, freeze)

    def block(self, s, freeze):
        h = s.h
        idx = h // self.Wn
        st = s if s.win[0] == idx else s._replace(win=(idx, 0, 0))
        pre = []
        if freeze:
            st = st._replace(f=h, pend=tuple(p for p in st.pend if p[0] + self.M <= h), queue=())
            pre.append("FREEZE")
        gain = sum(p[1] for p in st.pend if p[0] + self.M <= h)
        st = st._replace(pend=tuple(p for p in st.pend if p[0] + self.M > h),
                         extracted=st.extracted + gain)
        if gain:
            pre.append(f"spend matured +{gain}")
        if st.f < 0:
            q = list(st.queue)
            _, G, I = st.win
            served = []
            while q and G + q[0] <= self.K(idx):
                a = q.pop(0)
                G += a
                served.append((h, a))
            if served:
                pre.append(f"serve {[a for _, a in served]}")
                st = st._replace(win=(idx, G, I), queue=tuple(q),
                                 pend=tuple(sorted(st.pend + tuple(served))))
        menu = [("forge",)] if st.forge_h < 0 else []
        if st.f < 0:
            menu += [(m,) for m in self.moves]
        seqs = [((), st)]
        results = [((), st)]
        for _ in range(self.tpb):
            nxt = []
            for seq, cur in seqs:
                for tx in menu:
                    if (tx[0] == "forge") != (cur.forge_h < 0):
                        continue
                    r = self.apply(cur, tx, h)
                    if r is not None:
                        nxt.append((seq + (tx,), r))
            seqs = nxt
            results.extend(nxt)
        for seq, cur in results:
            yield (f"Block {h}: " + ", ".join(pre + [FMT[t[0]] for t in seq] or ["(empty)"]),
                   cur._replace(h=h + 1))

    def apply(self, s, tx, h):
        k = tx[0]
        if k == "forge":
            return s._replace(forge_h=h)
        idx, G, I = s.win
        a = {"small": self.tau, "large": 2 * self.tau, "exit1": 1, "exit2": 2, "exit3": 3}[k]
        if k == "exit3" and self.xcap and a > self.K(idx):
            return None                        # spec 0.3.1 X1 (SPEC-99): a reveal above K is invalid
        if k.startswith("exit") and self.exit == "spec":
            return s._replace(win=(idx, G + a, I), extracted=s.extracted + a)
        if G + a > self.K(idx):
            return s._replace(queue=s.queue + (a,))
        if a <= self.tau and I + a <= self.Ks(idx):
            return s._replace(win=(idx, G + a, I + a), extracted=s.extracted + a)
        return s._replace(win=(idx, G + a, I), pend=tuple(sorted(s.pend + ((h, a),))))


FMT = {"forge": "BREAK", "small": "forger withdraws 1", "large": "forger withdraws 2",
       "exit1": "forger's exit claim of 1 released", "exit2": "forger's exit claim of 2 released",
       "exit3": "forger's exit claim of 3 released"}

CONFIGS = [
    # O-1: released exit claims are paid outside the cap and maturity (spec as written).
    dict(name="outflow/spec released exit claims bypass the cap (O-1)",
         model=lambda: Outflow("outflow/spec-exit", exit="spec", moves=("exit2",), horizon=3),
         expect={"ExtractionWithinPerWindowBound"}),
    # O-2: the text's bound with one K, under a rising cap (K read per window, SPEC-83).
    dict(name="outflow/fixed, the bound with the break window's K and Ks (O-2)",
         model=lambda: Outflow("outflow/break-k", bounds=("sum", "breakK"), horizon=6),
         expect={"ExtractionWithinBoundAtBreakWindowK"}),
    # The fix: a released claim is a withdrawal; the per-window bound holds.
    # Spec 0.3.1 X1 (SPEC-99): a normal-mode reveal above K is invalid. Without it a released
    # claim of 3 > K = 2 waits in the queue behind nothing it could ever pass in window 0.
    dict(name="outflow/spec 0.3.1 without the X1 cap: a released claim above K is queued (B-4 for exits)",
         model=lambda: Outflow("outflow/no-x1", moves=("exit3",), horizon=2),
         expect={"QueueEntryServable"}),
    dict(name="outflow/spec 0.3.1: X1 cap, exits as withdrawals, rising cap, queue, freeze",
         model=lambda: Outflow("outflow/0.3.1", xcap=True, moves=("small", "large", "exit1", "exit2", "exit3"),
                               horizon=7),
         expect=set()),
    dict(name="outflow/fixed, exits as withdrawals, rising cap, queue, freeze",
         model=lambda: Outflow("outflow/fixed", horizon=8),
         expect=set()),
]
