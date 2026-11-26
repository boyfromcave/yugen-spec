"""Turnstile: the Yugen pool balance at block connect and disconnect (plan §5, §7, §9).

What is modelled
----------------
* Transparent YEC outside the pool (T), the pool balance (B), the note tree (every note
  commitment on the active chain, with its value) and the nullifier set.
* Transactions, one per block (a bundle is one transaction):
    dep v            deposit: T -> pool, one new note of value v
    wd n w           proof-based withdrawal: spend note n, pay w out, change back as a note
    xf a b           2-in/1-out transfer (2-in/2-out with one zero output, for state size)
    xf1 a            1-in transfer with a dummy spend (fresh dummy nullifier)
    forge v          a forged transfer: a note of value v appears inside the pool with no
                     deposit (the adversary has broken both proof systems)
    bundle [..] H    two transfers in one bundle with a host-fee list H
* Every transfer pays FEE out of the pool to the block's coinbase (outside the pool).
* The skip rule: a bundled transfer whose nullifier is already spent (on chain or earlier in
  the block) is skipped; it adds nothing and its fee is not counted. A bundle with no applied
  transfer is invalid. A leaf transaction with a spent nullifier invalidates the block.
* The turnstile: a block that would take B below zero is invalid.
* Host fee attribution: a bundle carries entries (lo, hi, share); each host is paid
  share/SHARE_DEN of the fees of its applied transfers in [lo, hi], share <= SHARE_CAP.
* Reorgs: the tip may be disconnected while the chain is within REORG_DEPTH of the highest
  height reached, then other blocks connected.
* Proof soundness is modelled as the honest statement of §4: each spent note is in the tree
  and unspent at the time of the proof, the nullifier is the note's, and values balance per
  transfer. Nothing in the honest statement says the two spends are different notes. The
  adversary may submit any transaction whose proof is honest, and forged notes after a break.

Undo modes
----------
* "record": disconnect replays an undo record written at connect (the applied set).
* "contents": disconnect unsets every nullifier of every transaction in the block, the way
  DisconnectBlock does for Sapling today (ref/ycash6/src/main.cpp:3031,
  `view.SetNullifiers(tx, false)`); balances and tree come from the record, as the node's
  per-block chain value pool does.
"""

from typing import NamedTuple

FEE = 1


class St(NamedTuple):
    T: int
    B: int
    notes: tuple          # sorted tuple of (nid, value, forged)
    nfs: frozenset        # spent nullifiers (note ids, or ("dummy", ...) ids)
    chain: tuple          # tuple of blocks; a block is a tx
    undo: tuple           # one undo record per block
    maxh: int
    forged: int


class Turnstile:
    def __init__(self, name, *, issued=3, horizon=4, reorg_depth=2, dep_values=(1, 2, 3),
                 forge_values=(2,), allow_dup_nf=True, undo="record",
                 count_skipped_fees=False, hosts=False, host_disjoint=False,
                 fee=1, share_den=2, share_cap=1, host_max_entries=2, enable=("dep", "wd", "xf", "xf1", "forge", "bundle")):
        self.name = name
        self.issued = issued
        self.horizon = horizon
        self.reorg_depth = reorg_depth
        self.dep_values = dep_values
        self.forge_values = forge_values
        self.allow_dup_nf = allow_dup_nf
        self.undo_mode = undo
        self.count_skipped_fees = count_skipped_fees
        self.hosts = hosts
        self.host_disjoint = host_disjoint
        self.fee = fee
        self.share_den = share_den
        self.share_cap = share_cap
        self.host_max_entries = host_max_entries
        self.enable = set(enable)
        self.invariants = [
            ("BalanceNonNegative", lambda s: s.B >= 0),
            ("OutsideNeverExceedsIssued", lambda s: s.T <= self.issued),
            ("Conservation", lambda s: s.T + s.B == self.issued),
            ("PoolSolventWithoutForgery", self.solvent),
            ("ReorgRestoresExactState", self.replay_matches),
        ]

    # ---- state helpers -------------------------------------------------------------
    def init(self):
        yield St(self.issued, 0, (), frozenset(), (), (), 0, 0)

    def unspent(self, s):
        return [(nid, v, f) for (nid, v, f) in s.notes if nid not in s.nfs]

    def solvent(self, s):
        if s.forged:
            return True
        return sum(v for (nid, v, f) in self.unspent(s)) == s.B

    def show(self, s):
        un = ",".join(f"{nid[0]}.{nid[1]}={v}{'F' if f else ''}" for (nid, v, f) in self.unspent(s))
        sp = ",".join(sorted(f"{x[0]}.{x[1]}" if isinstance(x[0], int) else "dummy" for x in s.nfs))
        return (f"h={len(s.chain)} T={s.T} B={s.B} unspent[{un}] spent[{sp}] forged={s.forged}")

    # ---- transaction semantics -----------------------------------------------------
    def transfer_parts(self, tx):
        """(nullifiers, value in, fee, outputs, transparent out) of one transfer."""
        kind = tx[0]
        if kind == "xf":
            _, a, b, va, vb = tx
            return (a, b), va + vb, self.fee, (va + vb - self.fee,), 0
        if kind == "xf1":
            _, a, va, dummy = tx
            return (a, dummy), va, self.fee, (va - self.fee,), 0
        if kind == "wd":
            _, a, va, w, dummy = tx
            return (a, dummy), va, self.fee, (va - w - self.fee,), w
        if kind == "forge":
            _, v, dummy = tx
            return (dummy,), 0, self.fee, (v,), 0
        raise ValueError(kind)

    def connect(self, parts, tx, h):
        """Apply block h holding tx. parts = (T, B, notes(dict), nfs(set), forged).
        Returns (parts', undo) or None if the block is invalid."""
        T, B, notes, nfs, forged = parts
        notes = dict(notes)
        nfs = set(nfs)
        undo_nfs, undo_notes = [], []
        kind = tx[0]
        T0, B0 = T, B

        def spend_ok(nfl, spent_in_block):
            for nf in nfl:
                if nf in nfs or nf in spent_in_block:
                    return False
            return True

        def well_formed(nfl):
            # The honest statement: each real spend opens a note in the tree.
            for nf in nfl:
                if isinstance(nf[0], int) and nf not in notes:
                    return False
            if not self.allow_dup_nf and len(set(nfl)) != len(nfl):
                return False
            return True

        if kind == "dep":
            v = tx[1]
            if T < v:
                return None
            T -= v
            B += v
            nid = (h, 0)
            notes[nid] = (v, False)
            undo_notes.append(nid)
        elif kind in ("xf", "xf1", "wd", "forge"):
            nfl, vin, fee, outs, wout = self.transfer_parts(tx)
            if not well_formed(nfl) or not spend_ok(nfl, set()):
                return None
            if kind != "forge" and any(o < 0 for o in outs):
                return None
            for nf in nfl:
                nfs.add(nf)
                undo_nfs.append(nf)
            for k, o in enumerate(outs):
                nid = (h, k)
                notes[nid] = (o, kind == "forge")
                undo_notes.append(nid)
            B -= fee + wout
            T += fee + wout
            if kind == "forge":
                forged += outs[0]
        elif kind == "bundle":
            _, txs, hostlist = tx
            spent_in_block = set()
            applied = []
            skipped_fees = 0
            for k, sub in enumerate(txs):
                nfl, vin, fee, outs, wout = self.transfer_parts(sub)
                if not well_formed(nfl) or any(o < 0 for o in outs):
                    return None
                if not spend_ok(nfl, spent_in_block):
                    skipped_fees += fee
                    continue
                for nf in nfl:
                    spent_in_block.add(nf)
                applied.append(k)
                for j, o in enumerate(outs):
                    nid = (h, 2 * k + j)
                    notes[nid] = (o, False)
                    undo_notes.append(nid)
                B -= fee + wout
                T += wout
            if not applied:
                return None
            for nf in spent_in_block:
                nfs.add(nf)
                undo_nfs.append(nf)
            fees = self.fee * len(applied)
            if self.count_skipped_fees:
                fees += skipped_fees  # coinbase claims the fee of a skipped transfer too
            host_total = 0
            if self.hosts:
                if self.host_disjoint:
                    last = -1
                    for (lo, hi, share) in hostlist:
                        if lo <= last or hi < lo:
                            return None
                        last = hi
                for (lo, hi, share) in hostlist:
                    if share > self.share_cap:
                        return None
                    n = sum(1 for k in applied if lo <= k <= hi)
                    host_total += (self.fee * n * share) // self.share_den
            # the coinbase: hosts get their shares, the miner gets the rest of the fees
            T += host_total + max(0, fees - host_total)
        else:
            raise ValueError(kind)
        if B < 0:
            return None  # the turnstile
        undo = (tuple(undo_nfs), tuple(undo_notes), T - T0, B - B0, tx)
        return (T, B, notes, nfs, forged), undo

    def disconnect(self, parts, undo):
        T, B, notes, nfs, forged = parts
        notes = dict(notes)
        nfs = set(nfs)
        undo_nfs, undo_notes, dT, dB, tx = undo
        if self.undo_mode == "record":
            for nf in undo_nfs:
                nfs.discard(nf)
        else:  # "contents": every nullifier the block's transactions carry
            subs = tx[1] if tx[0] == "bundle" else (tx,)
            for sub in subs:
                if sub[0] == "dep":
                    continue
                for nf in self.transfer_parts(sub)[0]:
                    nfs.discard(nf)
        for nid in undo_notes:
            v, f = notes.pop(nid)
            if f:
                forged -= v
        return (T - dT, B - dB, notes, nfs, forged)

    def pack(self, parts, chain, undo, maxh):
        T, B, notes, nfs, forged = parts
        return St(T, B, tuple(sorted((nid, v, f) for nid, (v, f) in notes.items())),
                  frozenset(nfs), chain, undo, maxh, forged)

    def unpack(self, s):
        return (s.T, s.B, {nid: (v, f) for (nid, v, f) in s.notes}, set(s.nfs), s.forged)

    def replay(self, chain):
        parts = (self.issued, 0, {}, set(), 0)
        for h, tx in enumerate(chain):
            r = self.connect(parts, tx, h)
            if r is None:
                return None
            parts = r[0]
        return parts

    def replay_matches(self, s):
        r = self.replay(s.chain)
        if r is None:
            return False
        return self.pack(r, s.chain, s.undo, s.maxh) == s

    # ---- candidate transactions ----------------------------------------------------
    def candidates(self, s):
        h = len(s.chain)
        notes = [(nid, v) for (nid, v, f) in s.notes]  # any note in the tree (spent or not):
        # a transaction spending an already-spent note is still a candidate; consensus or the
        # skip rule must reject or skip it.
        dummy = ("dummy", h)
        dummy2 = ("dummy", h, 1)
        if "dep" in self.enable:
            for v in self.dep_values:
                yield ("dep", v)
        if "forge" in self.enable:
            for v in self.forge_values:
                yield ("forge", v, dummy)
        transfers = []
        for i, (a, va) in enumerate(notes):
            if "xf1" in self.enable or "bundle" in self.enable:
                transfers.append(("xf1", a, va, dummy))
                transfers.append(("xf1", a, va, dummy2))
            if "wd" in self.enable:
                for w in range(0, va - self.fee + 1):
                    transfers.append(("wd", a, va, w, dummy))
            if "xf" in self.enable:
                for (b, vb) in notes[i:]:
                    transfers.append(("xf", a, b, va, vb))
        for t in transfers:
            if t[0] == "xf1" and "xf1" not in self.enable:
                continue
            if t[0] == "xf1" and t[3] == dummy2:
                continue
            yield t
        if "bundle" in self.enable:
            # two transfers in one bundle; the second may conflict with the first or with
            # the chain (the skip rule)
            pool = [t for t in transfers if t[0] in ("xf1", "wd")]
            for t1 in pool:
                for t2 in pool:
                    if t1[0] == "xf1" and t1[3] != dummy:
                        continue
                    if t2[0] == "xf1" and t2[3] != dummy2:
                        continue
                    if t2[0] == "wd":
                        t2 = ("wd",) + t2[1:4] + (dummy2,)
                    for hl in self.host_lists():
                        yield ("bundle", (t1, t2), hl)

    def host_lists(self):
        if not self.hosts:
            yield ()
            return
        ranges = [(0, 0), (1, 1), (0, 1)]
        entries = [(lo, hi, self.share_cap) for (lo, hi) in ranges]
        yield ()
        for a in entries:
            yield (a,)
        for a in entries:
            for b in entries:
                yield (a, b)
                if self.host_max_entries >= 3:
                    for c in entries:
                        yield (a, b, c)

    def next(self, s):
        h = len(s.chain)
        if h < self.horizon:
            for tx in self.candidates(s):
                r = self.connect(self.unpack(s), tx, h)
                if r is None:
                    continue
                parts, undo = r
                yield (f"Connect h={h} {fmt_tx(tx)}",
                       self.pack(parts, s.chain + (tx,), s.undo + (undo,), max(s.maxh, h + 1)))
        if h > 0 and s.maxh - (h - 1) <= self.reorg_depth:
            parts = self.disconnect(self.unpack(s), s.undo[-1])
            yield (f"Disconnect h={h - 1}", self.pack(parts, s.chain[:-1], s.undo[:-1], s.maxh))


def fmt_tx(tx):
    k = tx[0]
    nid = lambda x: f"{x[0]}.{x[1]}" if isinstance(x[0], int) else "dummy"
    if k == "dep":
        return f"deposit {tx[1]}"
    if k == "forge":
        return f"FORGED note of value {tx[1]}"
    if k == "xf":
        return f"transfer spends {nid(tx[1])}(v={tx[3]}) and {nid(tx[2])}(v={tx[4]})"
    if k == "xf1":
        return f"transfer spends {nid(tx[1])}(v={tx[2]})"
    if k == "wd":
        return f"withdraw {tx[3]} from {nid(tx[1])}(v={tx[2]})"
    if k == "bundle":
        hl = "" if not tx[2] else " hosts=" + str(list(tx[2]))
        return "bundle[" + "; ".join(fmt_tx(t) for t in tx[1]) + "]" + hl
    return str(tx)


ALL = {"BalanceNonNegative", "OutsideNeverExceedsIssued", "Conservation",
       "PoolSolventWithoutForgery", "ReorgRestoresExactState"}

# Each configuration isolates one rule. "expect" is the set of properties the configuration
# must violate: plan configurations reproduce a finding, fixed ones must check clean.
CONFIGS = [
    # T-1: the plan's skip rule as written does not reject a transfer whose two nullifiers
    # are equal; an honest proof then spends one note twice.
    dict(name="turnstile/plan-dup-nullifier (T-1)",
         model=lambda: Turnstile("turnstile/plan-dup-nullifier", allow_dup_nf=True,
                                 enable=("dep", "xf"), reorg_depth=0, horizon=3),
         expect={"PoolSolventWithoutForgery"}),
    # T-2: reorg undo by transaction contents unsets the nullifier of a skipped transfer.
    dict(name="turnstile/plan-undo-by-contents (T-2)",
         model=lambda: Turnstile("turnstile/plan-undo-by-contents", allow_dup_nf=False,
                                 undo="contents", enable=("dep", "xf1", "bundle"),
                                 dep_values=(1, 2), issued=3, horizon=4),
         expect={"ReorgRestoresExactState", "PoolSolventWithoutForgery"}),
    # T-3: host-fee entries with overlapping ranges are paid twice for one fee.
    dict(name="turnstile/plan-host-overlap (T-3)",
         model=lambda: Turnstile("turnstile/plan-host-overlap", allow_dup_nf=False,
                                 hosts=True, host_disjoint=False, fee=2, issued=4,
                                 host_max_entries=3,
                                 dep_values=(4,), enable=("dep", "bundle", "wd"),
                                 reorg_depth=0, horizon=2),
         expect={"Conservation", "OutsideNeverExceedsIssued"}),
    # Mutation (not a plan rule): counting a skipped transfer's fee must be caught.
    dict(name="turnstile/mutation-count-skipped-fee",
         model=lambda: Turnstile("turnstile/mutation-count-skipped-fee", allow_dup_nf=False,
                                 count_skipped_fees=True, enable=("dep", "xf1", "bundle"),
                                 dep_values=(2,), issued=2, reorg_depth=0, horizon=3),
         expect={"Conservation", "OutsideNeverExceedsIssued"}),
    # The fixed rules, all transaction kinds, forgery, reorgs to depth 2.
    dict(name="turnstile/fixed",
         model=lambda: Turnstile("turnstile/fixed", allow_dup_nf=False, undo="record",
                                 dep_values=(1, 2, 3), issued=3, horizon=4, reorg_depth=2),
         expect=set()),
    dict(name="turnstile/fixed-hosts",
         model=lambda: Turnstile("turnstile/fixed-hosts", allow_dup_nf=False, hosts=True,
                                 host_disjoint=True, fee=2, issued=4, dep_values=(2, 4),
                                 enable=("dep", "xf1", "bundle", "forge"), forge_values=(2,),
                                 reorg_depth=1, horizon=3),
         expect=set()),
]
