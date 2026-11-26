"""Bundle: spec 0.3 §15.6 bundle evaluation (B0 to B9, skip rules S1 to S3) with the outflow
rules of §13.3.5 (gross cap, immediate budget, maturity, queue), frozen-mode voiding (§13.3.8),
host fees by record (§13.3.3, §15.4) and the undo data (§13.3.2, B9).

What is modelled
----------------
* Transparent outputs (id, value, owner, status): status "f" free, ("m", c) maturing from
  height c (spendable at c + M), "q" a queued withdrawal's locked output. Alice owns a
  transparent coin and the withdrawal outputs; coinbase fee outputs belong to hosts and the
  miner and mature (S-5c).
* The pool: balance B, the note tree (every note on the active chain), the nullifier set.
* Transactions, one per block:
    bundle [t1; t2] R   one or two transfers, records R (one record over both, or one each)
    leaf wd             a leaf withdrawal (invalid, not skipped, if its nullifier is spent)
    move u              Alice spends coin u in an ordinary transparent transaction (it can
                        front-run her own deposit sitting in a host's bundle)
    freeze              a canary fires: frozen mode at that transaction
  Transfers: dep u (deposit coin u; its two dummy nullifiers are fixed by the transfer, so the
  same deposit in a second bundle is skipped by S1) and wd n w (spend note n, pay w out,
  change note back).
* Skip rules S1 (a nullifier already spent: on chain, earlier in the block or in the bundle),
  S2 (a deposit input missing or not yet spendable), S3 (B + vb_in - fee > cap); B7 (a bundle
  with nothing applied is invalid); B6 classification of each applied withdrawal; queue
  service at the start of each block; voiding at a freeze; coinbase fee outputs per record.
* Reorgs: the tip may be disconnected within REORG of the highest height; disconnect replays
  the block's undo record as the variant under test writes it.

Variants (spec 0.3 as written, or the fix):
  queue_debit  "twice": an applied queued withdrawal changes B by -vb_out (B6, §13.3.2 first
               sentence) and serving it debits its amount again (§13.3.2 "a served queue entry
               debits its amount"); "apply": B is debited once, at application.
  void_credit  False: voiding moves no value (§13.3.2 "nothing else changes it"), so the
               voided amounts are claims on a B_f that does not hold them; True: voiding
               credits the voided amount back to B.
  undo_gi      "bundle": G and I are in the undo record for a bundle only (§13.3.2, B9);
               "block": G, I (and the window) before the block are in every block's record.
  wd_max       None: any vb_out is valid; "K": a withdrawal with vb_out > K is invalid when
               it is reached (the model's fix); "first": spec 0.3.1 SPEC-99, a bundle holding a
               withdrawal above K fails before the skip rules are applied.
  res          spec 0.3.1 SPEC-106: floor(res * F / den) of a block's applied fees F goes to the
               canary reserve (outside the pool, never voided, not spendable here); the miner's
               output is F less the host payouts and that share. 0: no reserve (spec 0.3).
"""

from typing import NamedTuple

A = "A"


class BS(NamedTuple):
    utxos: frozenset      # (id, value, owner, status)
    queue: tuple          # ids of queued outputs, in order
    notes: frozenset      # (id, value)
    nfs: frozenset
    B: int
    G: int
    I: int
    win: int
    frozen: bool
    vclaims: int          # face value of voided outputs and queue entries (frozen-mode claims)
    seen: frozenset       # (id, value) of every coin Alice ever held on this chain
    ok: tuple            # (host payouts within applied fees, skipped transfers moved nothing)
    chain: tuple
    undo: tuple
    maxh: int


class Bundle:
    def __init__(self, name, *, queue_debit="apply", void_credit=True, undo_gi="block",
                 wd_max="K", fee=1, cap=5, K=2, Ks=1, tau=1, Wn=2, M=2, horizon=4, reorg=1,
                 note0=3, coin0=2, share=1, den=2, kinds=("bundle", "leaf", "move", "freeze"),
                 max_transfers=2, res=0):
        self.name = name
        self.queue_debit, self.void_credit, self.undo_gi, self.wd_max = \
            queue_debit, void_credit, undo_gi, wd_max
        self.fee, self.cap, self.K, self.Ks, self.tau, self.Wn, self.M = fee, cap, K, Ks, tau, Wn, M
        self.H, self.reorg = horizon, reorg
        self.note0, self.coin0 = note0, coin0
        self.issued = note0 + coin0
        self.share, self.den = share, den
        self.kinds = set(kinds)
        self.max_transfers = max_transfers
        self.res = res
        self.cov = None   # a dict to count which rules fire (coverage), or None
        self.invariants = [
            ("BalanceNonNegative", lambda s: s.B >= 0),
            ("Conservation", lambda s: sum(u[1] for u in s.utxos) + s.B == self.issued),
            ("PoolBacksNotesAndClaims", lambda s: s.B >= self.unspent(s) + s.vclaims),
            ("QueueEntryServable", lambda s: all(self.amount(s, q) <= self.K for q in s.queue)),
            ("ReorgRestoresExactState", self.replay_matches),
            ("HostPaidOnlyForAppliedFees", lambda s: s.ok[0]),
            ("SkippedTransferMovesNoValue", lambda s: s.ok[1]),
        ]

    # ---- helpers -------------------------------------------------------------------
    def init(self):
        yield BS(frozenset({("c0", self.coin0, A, "f")}), (), frozenset({("n0", self.note0)}),
                 frozenset(), self.note0, 0, 0, 0, False, 0,
                 frozenset({("c0", self.coin0)}), (True, True), (), (), 0)

    def unspent(self, s):
        return sum(v for (nid, v) in s.notes if nid not in s.nfs)

    def amount(self, s, uid):
        for u in s.utxos:
            if u[0] == uid:
                return u[1]
        return 0

    def spendable(self, status, h):
        return status == "f" or (status != "q" and status[1] + self.M <= h)

    def show(self, s):
        ut = ",".join(f"{u[0]}={u[1]}{u[2]}:{u[3] if u[3] in ('f', 'q') else 'm' + str(u[3][1])}"
                      for u in sorted(s.utxos))
        un = ",".join(f"{n}={v}" for (n, v) in sorted(s.notes) if n not in s.nfs)
        return (f"h={len(s.chain)} B={s.B} G={s.G} I={s.I} frozen={s.frozen} claims={s.vclaims} "
                f"coins[{ut}] queue={list(s.queue)} notes[{un}]")

    # ---- one block -----------------------------------------------------------------
    def connect(self, s, tx, h):
        """Returns (fields dict, undo record) or None."""
        utx = {u[0]: u for u in s.utxos}
        queue = list(s.queue)
        notes = set(s.notes)
        nfs = set(s.nfs)
        B, G, I, win, frozen, vcl = s.B, s.G, s.I, s.win, s.frozen, s.vclaims
        seen = set(s.seen)
        rec = dict(B=B, G=G, I=I, win=win, queue=tuple(queue), frozen=frozen, vclaims=vcl,
                   served=(), voided=(), created=(), spent=(), nfs=(), notes=(), seen=(),
                   bundle_gi=None, hostok=True, skipok=True)
        widx = h // self.Wn
        if widx != win:
            G, I, win = 0, 0, widx
        served = []
        if not frozen:
            while queue and G + utx[queue[0]][1] <= self.K:
                q = queue.pop(0)
                u = utx[q]
                G += u[1]
                utx[q] = (q, u[1], u[2], ("m", h))
                served.append(q)
                self._c("served")
                if self.queue_debit == "twice":
                    B -= u[1]
        rec["served"] = tuple(served)
        kind = tx[0]
        created, spent, nadd, noteadd, seenadd = [], [], [], [], []
        if kind == "freeze":
            if frozen:
                return None
            voided = []
            for uid, u in list(utx.items()):
                st = u[3]
                if st == "q" or (st != "f" and st[1] + self.M > h):
                    voided.append(u)
                    self._c("voided")
                    del utx[uid]
                    vcl += u[1]
                    if self.void_credit:
                        B += u[1]
            queue = []
            frozen = True
            rec["voided"] = tuple(sorted(voided))
        elif kind == "move":
            if frozen:
                return None
            uid = tx[1]
            u = utx.get(uid)
            if u is None or u[2] != A or not self.spendable(u[3], h):
                return None
            del utx[uid]
            nid = f"mv{h}"
            utx[nid] = (nid, u[1], A, "f")
            spent.append(u)
            created.append(nid)
            seen.add((nid, u[1]))
            seenadd.append((nid, u[1]))
        elif kind in ("bundle", "leaf"):
            if frozen:
                return None
            if kind == "bundle":
                rec["bundle_gi"] = (G, I, win)
            transfers = tx[1] if kind == "bundle" else (tx[1],)
            records = tx[2] if kind == "bundle" else ((len(transfers), 0, None),)
            if self.wd_max == "first" and any(t[0] == "wd" and t[3] > self.K for t in transfers):
                return None                                            # SPEC-99: before S1
            applied = []
            moved_skipped = False
            for k, t in enumerate(transfers):
                nfl = self.nullifiers(t)
                if any(nf in nfs for nf in nfl):                       # S1
                    if kind == "leaf":
                        return None
                    self._c("S1")
                    continue
                if t[0] == "dep":
                    u = utx.get(t[1])
                    if u is None or u[2] != A or not self.spendable(u[3], h):   # S2
                        self._c("S2")
                        continue
                    if B + u[1] - self.fee > self.cap:                 # S3
                        self._c("S3")
                        continue
                    if u[1] != t[2]:
                        return None                                    # balance equation
                    del utx[t[1]]
                    spent.append(u)
                    B += u[1] - self.fee
                    nid = f"n{h}.{k}"
                    if u[1] - self.fee > 0:
                        notes.add((nid, u[1] - self.fee))
                        noteadd.append((nid, u[1] - self.fee))
                else:
                    _, n, v, w = t
                    if self.wd_max in ("K", "first") and w > self.K:
                        return None
                    if B < w + self.fee:
                        return None
                    B -= w + self.fee
                    if v - w - self.fee > 0:
                        nid = f"n{h}.{k}"
                        notes.add((nid, v - w - self.fee))
                        noteadd.append((nid, v - w - self.fee))
                    oid = f"o{h}.{k}"
                    if G + w > self.K:
                        st = "q"
                        self._c("queued")
                        queue.append(oid)
                    elif w <= self.tau and I + w <= self.Ks:
                        st = "f"
                        G += w
                        I += w
                    else:
                        st = ("m", h)
                        G += w
                    utx[oid] = (oid, w, A, st)
                    created.append(oid)
                    seen.add((oid, w))
                    seenadd.append((oid, w))
                for nf in nfl:
                    nfs.add(nf)
                    nadd.append(nf)
                applied.append(k)
            if not applied:
                return None                                            # B7
            # the coinbase: each record's host is owed floor(share * F_r / den)
            fees = self.fee * len(applied)
            pay = {}
            lo = 0
            for (count, share, host) in records:
                fr = self.fee * sum(1 for k in applied if lo <= k < lo + count)
                if host is not None:
                    pay[host] = pay.get(host, 0) + (share * fr) // self.den
                lo += count
            hostsum = sum(pay.values())
            reserve = (self.res * fees) // self.den
            if reserve > 0:
                rid = f"rc{h}"
                utx[rid] = (rid, reserve, "R", "f")
                created.append(rid)
            rec["hostok"] = hostsum + reserve <= fees and all(
                p <= self.fee * len(applied) for p in pay.values())
            for host, p in sorted(pay.items()):
                if p > 0:
                    self._c("paid-" + host)
                    cid = f"cb{h}{host}"
                    utx[cid] = (cid, p, host, ("m", h))
                    created.append(cid)
            if fees - hostsum - reserve > 0:
                cid = f"cb{h}M"
                utx[cid] = (cid, fees - hostsum - reserve, "M", ("m", h))
                created.append(cid)
            # a skipped transfer spends no input and creates no output
            app_inputs = {t[1] for k, t in enumerate(transfers) if k in applied and t[0] == "dep"}
            app_outs = {f"o{h}.{k}" for k in applied}
            rec["skipok"] = all(u[0] in app_inputs for u in spent) and all(
                c in app_outs or c.startswith(("cb", "rc")) for c in created)
        else:
            raise ValueError(kind)
        if B < 0:
            return None
        rec.update(created=tuple(created), spent=tuple(spent), nfs=tuple(nadd),
                   notes=tuple(noteadd), seen=tuple(seenadd))
        fields = dict(utxos=frozenset(utx.values()), queue=tuple(queue), notes=frozenset(notes),
                      nfs=frozenset(nfs), B=B, G=G, I=I, win=win, frozen=frozen, vclaims=vcl,
                      seen=frozenset(seen), ok=(s.ok[0] and rec["hostok"], s.ok[1] and rec["skipok"]))
        return fields, self.freeze_rec(rec)

    @staticmethod
    def freeze_rec(r):
        return (r["B"], r["G"], r["I"], r["win"], r["queue"], r["frozen"], r["vclaims"],
                r["served"], r["voided"], r["created"], r["spent"], r["nfs"], r["notes"],
                r["seen"], r["bundle_gi"], r["hostok"], r["skipok"])

    def _c(self, k):
        if self.cov is not None:
            self.cov[k] = self.cov.get(k, 0) + 1

    def nullifiers(self, t):
        if t[0] == "dep":
            return (("d", t[1], 0), ("d", t[1], 1))
        return (t[1], ("w", t[1], t[3]))

    def disconnect(self, s):
        (B0, G0, I0, win0, queue0, frozen0, vcl0, served, voided, created, spent, nadd,
         noteadd, seenadd, bundle_gi, _, _) = s.undo[-1]
        utx = {u[0]: u for u in s.utxos}
        for c in created:
            del utx[c]
        for u in spent:
            utx[u[0]] = u
        for u in voided:
            utx[u[0]] = u
        for q in served:
            u = utx[q]
            utx[q] = (q, u[1], u[2], "q")
        if self.undo_gi == "block":
            G, I, win = G0, I0, win0
        elif bundle_gi is not None:
            G, I, win = bundle_gi
        else:
            G, I, win = s.G, s.I, s.win
        nfs = set(s.nfs) - set(nadd)
        notes = set(s.notes) - set(noteadd)
        seen = set(s.seen) - set(seenadd)
        return BS(frozenset(utx.values()), queue0, frozenset(notes), frozenset(nfs), B0, G, I, win,
                  frozen0, vcl0, frozenset(seen), s.ok, s.chain[:-1], s.undo[:-1], s.maxh)

    # ---- the reorg property: the state equals a replay of its chain -------------------
    def norm(self, s):
        """The state a node acts on at the next height: window totals of a past window are
        reset by the next block, so they are compared as reset."""
        h = len(s.chain)
        G, I, win = (s.G, s.I, s.win) if s.win == h // self.Wn else (0, 0, h // self.Wn)
        return (s.utxos, s.queue, s.notes, s.nfs, s.B, G, I, win, s.frozen, s.vclaims, s.seen)

    def replay_matches(self, s):
        if not self.reorg:
            return True
        cur = next(self.init())
        for h, tx in enumerate(s.chain):
            r = self.connect(cur, tx, h)
            if r is None:
                return False
            fields, rec = r
            cur = cur._replace(chain=cur.chain + (tx,), undo=cur.undo + (rec,), **fields)
        return self.norm(cur) == self.norm(s)

    # ---- candidates ----------------------------------------------------------------
    def transfers(self, s):
        out = []
        for (uid, v) in sorted(s.seen):
            if v >= self.fee:     # a deposit's value balance pays its fee (C7)
                out.append(("dep", uid, v))
        for (nid, v) in sorted(s.notes):
            for w in range(1, v - self.fee + 1):
                out.append(("wd", nid, v, w))
        return out

    def candidates(self, s):
        ts = self.transfers(s)
        if "freeze" in self.kinds:
            yield ("freeze",)
        if "move" in self.kinds:
            for u in sorted(s.utxos):
                if u[2] == A:
                    yield ("move", u[0])
        if "leaf" in self.kinds:
            for t in ts:
                if t[0] == "wd":
                    yield ("leaf", t)
        if "bundle" in self.kinds:
            for t in ts:
                yield ("bundle", (t,), ((1, self.share, "H1"),))
            if self.max_transfers >= 2:
                for t1 in ts:
                    for t2 in ts:
                        if t1 == t2 and t1[0] == "dep":
                            continue
                        yield ("bundle", (t1, t2), ((2, self.share, "H1"),))
                        yield ("bundle", (t1, t2), ((1, self.share, "H1"), (1, self.share, "H2")))

    def next(self, s):
        h = len(s.chain)
        if h < self.H:
            for tx in self.candidates(s):
                r = self.connect(s, tx, h)
                if r is None:
                    continue
                fields, rec = r
                if self.reorg:
                    t = s._replace(chain=s.chain + (tx,), undo=s.undo + (rec,),
                                   maxh=max(s.maxh, h + 1), **fields)
                else:   # no reorgs: the height alone stands for the chain
                    t = s._replace(chain=s.chain + (None,), maxh=h + 1, **fields)
                yield (f"Connect h={h} {fmt(tx)}", t)
        if h > 0 and s.maxh - (h - 1) <= self.reorg:
            yield (f"Disconnect h={h - 1}", self.disconnect(s))


def fmt(tx):
    def t(x):
        if x[0] == "dep":
            return f"deposit coin {x[1]}={x[2]}"
        return f"withdraw {x[3]} from note {x[1]}={x[2]}"
    k = tx[0]
    if k == "bundle":
        return "bundle[" + "; ".join(t(x) for x in tx[1]) + "] records=" + str(
            [(c, h) for (c, _, h) in tx[2]])
    if k == "leaf":
        return "leaf " + t(tx[1])
    if k == "move":
        return f"Alice spends coin {tx[1]} in a transparent transaction"
    return "FREEZE (a canary fires)"


SPEC = dict(queue_debit="twice", void_credit=False, undo_gi="bundle", wd_max=None, res=0)
FIX = dict(queue_debit="apply", void_credit=True, undo_gi="block", wd_max="K", res=0)
S031 = dict(queue_debit="apply", void_credit=True, undo_gi="block", wd_max="first", res=1)


def cfg(name, expect, **kw):
    over = {k: v for k, v in kw.items() if k in SPEC}
    rest = {k: v for k, v in kw.items() if k not in SPEC}
    params = dict(FIX, **over)
    return dict(name=name, model=lambda: Bundle(name, **params, **rest), expect=expect)


CONFIGS = [
    # B-1: a queued withdrawal is debited when applied (B6) and again when served (§13.3.2).
    cfg("bundle/spec queued withdrawal debited twice (B-1)", {"Conservation", "PoolBacksNotesAndClaims"},
        queue_debit="twice", note0=5, cap=7, kinds=("bundle",), max_transfers=1, horizon=4, reorg=0),
    # B-2: voiding moves no value, so B_f does not hold the voided claims (§13.3.8, §13.3.9).
    cfg("bundle/spec voided outputs are claims on a pool that does not hold them (B-2)",
        {"Conservation", "PoolBacksNotesAndClaims"}, void_credit=False,
        kinds=("bundle", "freeze"), horizon=3, reorg=0),
    # B-3: a leaf withdrawal's G and I are in no undo record (§13.3.2 lists them for bundles).
    cfg("bundle/spec G and I of a leaf withdrawal not in the undo record (B-3)",
        {"ReorgRestoresExactState"}, undo_gi="bundle", kinds=("leaf",), horizon=3, reorg=1),
    # B-4: a withdrawal above K is queued and can never be served; it blocks the FIFO queue.
    cfg("bundle/spec withdrawal above K blocks the queue for good (B-4)", note0=4,
        expect={"QueueEntryServable"}, wd_max=None, kinds=("leaf",), horizon=1, reorg=0),
    # The fixed rules, every transaction kind, front-running, races, a freeze, reorgs.
    cfg("bundle/fixed", set(), horizon=4, reorg=1),
    cfg("bundle/fixed queue, service and voiding", set(), K=1, Ks=1, note0=4, coin0=1, cap=5,
        kinds=("bundle", "leaf", "freeze"), max_transfers=1, horizon=4, reorg=1),
    cfg("bundle/fixed tight cap (S3), host records, front-running", set(), fee=2, note0=6, coin0=3,
        cap=6, K=4, Ks=2, tau=2, kinds=("bundle", "move"), horizon=3, reorg=1),
    # Spec 0.3.1 as written: B-1 to B-4 (SPEC-96 to SPEC-99) with SPEC-99's check before the
    # skip rules and SPEC-106's reserve share of the fees, against every earlier adversary.
    cfg("bundle/spec 0.3.1: all kinds, front-running, races, freeze, reorgs", set(), **S031,
        horizon=4, reorg=1),
    # A note of 4 makes withdrawals of 3 > K = 2 possible, skipped or not (SPEC-99's placement).
    cfg("bundle/spec 0.3.1: withdrawals above K beside skipped transfers", set(), **S031,
        note0=4, cap=6, horizon=3, reorg=1),
    cfg("bundle/spec 0.3.1: queue, service, voiding", set(), **S031, K=1, Ks=1, note0=4, coin0=1,
        cap=5, kinds=("bundle", "leaf", "freeze"), max_transfers=1, horizon=4, reorg=1),
    cfg("bundle/spec 0.3.1: tight cap (S3), host records and reserve share, front-running", set(),
        **S031, fee=2, note0=6, coin0=3, cap=6, K=4, Ks=2, tau=2, kinds=("bundle", "move"),
        horizon=3, reorg=1),
]
