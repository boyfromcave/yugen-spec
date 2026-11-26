"""Anchor: fresh statements and reorganisations, yugen-spec 0.4 §7.2, §7.3, §8.1, §8.4
(SPEC-135, SPEC-154).

Model `Reorg`. A chain of blocks from genesis (height 0); the miner of every block chooses its
hash (a variant bit, so two blocks at one height can carry the same transactions and different
hashes) and which mempool transfers to include; the chain can lose its top blocks to a
reorganisation of depth at most D below the highest tip reached (disconnects, then new blocks).
A block's hash is the chain prefix up to it (it commits to its parent and its contents). The
note-tree root at a height is the number of transfers applied up to it, so a stretch of blocks
without transfers keeps the root: the quiet stretch of §7.3.

One honest wallet spends one note (nullifier 1); it anchors at `tip - AMD` (§8.3, at least
`ACT`), and its transfer commits to the anchor height, the anchor root and, under 0.4, the
anchor block hash. Wallet rule (§8.4): when its transfer is neither on the chain nor in the
mempool, it makes it again at a new anchor, same nullifier. A replayer holds every version it
has seen and may submit any of them again; it may also submit a transfer anchored below
activation (a statement against the constant root E_20).

Rules:
  rule="0.4"      the node checks the anchor block hash (P7 covers it) and h_a >= ACT
  rule="0.3.4"    root only, no activation bound: the transfer hash had no block hash
  mempool=True    §8.4's mempool rule: on disconnect of height y, evict every transfer anchored
                  at y or above; re-check expiry at every new tip
  remake=False    a wallet that never makes its transfer again
  wallet="0.4"    the wallet judges "dropped" by its node's mempool (0.4: neither on the chain nor
                  in the mempool)
  wallet="0.4.1"  SPEC-159: a version is dropped when the chain's block at its anchor height has
                  another hash or its anchor expired (the next block above h_a + Wa), whatever a
                  mempool shows; the wallet waits while the chain has no block at h_a, and makes
                  the payment again only when every version it made is dropped
  resubmit=True   (0.4.1) the wallet submits again a version it waits on that its node's mempool
                  does not hold and that is valid for the next block (the re-check's proposed text)
Properties:
  AcceptedOnlyWithAnchorBlock  every transfer on the chain has its anchor block on the chain
  NoAnchorBelowActivation      no transfer on the chain anchors below ACT
  NoDoubleSpend                nullifier 1 at most once on the chain
  MempoolValid                 every mempool transfer would be valid in the next block
  PaymentRecoverable           at every state the honest payment is applied, or a transfer
                               of it in the mempool is valid for the next block, or the wallet
                               (seeing none) makes it again: never lost
  WalletCanAct                 (wallet 0.4.1) at every state the payment is applied, or a version
                               in the mempool is valid for the next block, or the wallet waits for
                               the chain to reach an anchor height, or the wallet has a move (make
                               again, or resubmit): never a valid payment that is nowhere while the
                               wallet waits
"""

from typing import NamedTuple


class RS(NamedTuple):
    chain: tuple      # blocks (variant, txs); txs a tuple of transfer ids
    maxh: int         # highest tip reached (reorg depth is measured from it)
    reorgs: int       # disconnects so far
    mempool: frozenset
    versions: tuple   # the wallet's transfers: (h_a, anchor hash, root) by id 1..n; id 0: pre-activation
    seen: frozenset   # transfer ids the replayer holds


PRE = 0               # the replayer's transfer anchored below activation


class Reorg:
    def __init__(self, name, *, H=6, Wa=2, AMD=1, ACT=1, D=2, RMAX=2, VMAX=4, rule="0.4",
                 mempool=True, remake=True, replay=True, wallet="0.4", resubmit=False):
        self.name = name
        self.wallet, self.resubmit = wallet, resubmit
        self.H, self.Wa, self.AMD, self.ACT, self.D, self.RMAX, self.VMAX = H, Wa, AMD, ACT, D, RMAX, VMAX
        self.rule, self.mempool_rule, self.remake, self.replay = rule, mempool, remake, replay
        self.invariants = [
            ("AcceptedOnlyWithAnchorBlock", self.inv_anchor),
            ("NoAnchorBelowActivation", self.inv_act),
            ("NoDoubleSpend", lambda s: sum(1 for t in self.on_chain(s) if t != PRE) <= 1),
        ]
        if mempool:
            self.invariants.append(("MempoolValid", self.inv_mempool))
        if wallet == "0.4":
            self.invariants.append(("PaymentRecoverable", self.recoverable))
        else:
            self.invariants.append(("WalletCanAct", self.can_act))

    # ---- chain functions ---------------------------------------------------------------
    @staticmethod
    def tip(s):
        return len(s.chain) - 1

    @staticmethod
    def bhash(chain, y):
        return chain[:y + 1]

    @staticmethod
    def root(chain, y):
        return sum(len(b[1]) for b in chain[:y + 1])

    def on_chain(self, s):
        return [t for b in s.chain for t in b[1]]

    def tx(self, s, i):
        return (0, (), 0) if i == PRE else s.versions[i - 1]

    def valid(self, s, chain, i, y, spent):
        """Is transfer i valid in a block at height y on top of `chain` (heights < y)?"""
        ha, hh, rt = self.tx(s, i)
        if i != PRE and spent:
            return False
        if not (1 <= y - ha <= self.Wa) or ha > len(chain) - 1:
            return False
        if self.rule == "0.4":
            return ha >= self.ACT and self.bhash(chain, ha) == hh and self.root(chain, ha) == rt
        return self.root(chain, ha) == rt

    # ---- properties --------------------------------------------------------------------
    def inv_anchor(self, s):
        for y, b in enumerate(s.chain):
            for i in b[1]:
                ha, hh, _ = self.tx(s, i)
                if i != PRE and self.bhash(s.chain, ha) != hh:
                    return False
        return True

    def inv_act(self, s):
        return all(self.tx(s, i)[0] >= self.ACT for b in s.chain for i in b[1])

    def inv_mempool(self, s):
        spent = any(t != PRE for t in self.on_chain(s))
        return all(self.valid(s, s.chain, i, self.tip(s) + 1, spent) for i in s.mempool)

    def recoverable(self, s):
        spent = self.paid(s)
        if spent:
            return True
        if any(i != PRE and self.valid(s, s.chain, i, self.tip(s) + 1, spent) for i in s.mempool):
            return True
        live = any(i != PRE for i in s.mempool)
        # VMAX only bounds the exploration (censoring miners can expire many versions)
        return not live and (self.remake or not s.versions)

    # ---- the 0.4.1 wallet rule (SPEC-159) -------------------------------------------------
    def dropped(self, s, v):
        ha, hh, _ = v
        tip = self.tip(s)
        return tip >= ha and (self.bhash(s.chain, ha) != hh or tip + 1 > ha + self.Wa)

    def all_dropped(self, s):
        return all(self.dropped(s, v) for v in s.versions)

    def resubmittable(self, s):
        tip = self.tip(s)
        return [i for i, v in enumerate(s.versions, 1)
                if i not in s.mempool and not self.dropped(s, v) and self.valid(s, s.chain, i, tip + 1, False)]

    def can_act(self, s):
        if self.paid(s):
            return True
        tip = self.tip(s)
        if any(i != PRE and self.valid(s, s.chain, i, tip + 1, False) for i in s.mempool):
            return True
        if any(tip < v[0] for v in s.versions):
            return True                    # waits for the chain to reach the anchor height
        if self.all_dropped(s) and (self.remake or not s.versions):
            return True                    # makes it again (VMAX only bounds the exploration)
        return self.resubmit and bool(self.resubmittable(s))

    def paid(self, s):
        return any(t != PRE for t in self.on_chain(s))

    # ---- transitions -------------------------------------------------------------------
    def init(self):
        yield RS(((0, ()),), 0, 0, frozenset(), (), frozenset([PRE]) if self.replay else frozenset())

    def show(self, s):
        ch = " ".join(f"{y}:{'ab'[b[0]]}{list(b[1]) if b[1] else ''}" for y, b in enumerate(s.chain))
        vs = ", ".join(f"T{i + 1}(h_a={v[0]}, block={'-'.join('ab'[x[0]] for x in v[1])}, root={v[2]})"
                       for i, v in enumerate(s.versions))
        return (f"chain [{ch}] maxh={s.maxh} reorgs={s.reorgs} mempool={sorted(s.mempool)} "
                f"wallet transfers [{vs}] replayer holds {sorted(s.seen)}")

    def evict(self, s, chain, mempool):
        """§8.4 expiry and conflicts at the new tip."""
        spent = any(t != PRE for b in chain for t in b[1])
        y = len(chain)
        return frozenset(i for i in mempool if self.valid(s, chain, i, y, spent))

    def next(self, s):
        tip = self.tip(s)
        spent = self.paid(s)
        # mine a block: the miner picks its hash and a subset of the valid mempool transfers
        if tip < self.H:
            cand = sorted(i for i in s.mempool if self.valid(s, s.chain, i, tip + 1, spent))
            subsets = [()]
            for i in cand:
                subsets += [x + (i,) for x in subsets]
            for v in (0, 1):
                for sub in subsets:
                    if sum(1 for i in sub if i != PRE) > 1:
                        continue
                    chain = s.chain + ((v, sub),)
                    mp = s.mempool - set(sub)
                    if self.mempool_rule:
                        mp = self.evict(s, chain, mp)
                    lab = f"Mine block {tip + 1} hash {'ab'[v]}" + (f" with {list(sub)}" if sub else "")
                    yield (lab, s._replace(chain=chain, maxh=max(s.maxh, tip + 1), mempool=mp,
                                           seen=s.seen | set(sub) if self.replay else s.seen))
        # disconnect the top block (a reorganisation in progress)
        if tip >= 1 and tip - 1 >= s.maxh - self.D and s.reorgs < self.RMAX:
            back = s.chain[-1][1]
            chain = s.chain[:-1]
            mp = s.mempool | set(back)
            if self.mempool_rule:
                mp = frozenset(i for i in mp if self.tx(s, i)[0] < tip)
                mp = self.evict(s, chain, mp)
            yield (f"Disconnect block {tip}", s._replace(chain=chain, reorgs=s.reorgs + 1, mempool=mp))
        # the wallet makes (or makes again) its transfer
        ha = tip - self.AMD
        if self.wallet == "0.4":
            live = spent or any(i != PRE for i in s.mempool)
        else:
            live = spent or not self.all_dropped(s)
        if (not live and ha >= self.ACT and len(s.versions) < self.VMAX
                and (self.remake or not s.versions)):
            v = (ha, self.bhash(s.chain, ha), self.root(s.chain, ha))
            i = len(s.versions) + 1
            yield (f"Wallet makes T{i} at anchor {ha}",
                   s._replace(versions=s.versions + (v,), mempool=s.mempool | {i},
                              seen=s.seen | {i} if self.replay else s.seen))
        if self.wallet == "0.4.1" and self.resubmit and not spent:
            for i in self.resubmittable(s):
                yield (f"Wallet submits T{i} again", s._replace(mempool=s.mempool | {i}))
        # the replayer submits a transfer it holds
        if self.replay:
            for i in sorted(s.seen - s.mempool):
                if self.mempool_rule and not self.valid(s, s.chain, i, tip + 1, spent):
                    continue
                yield (f"Replayer submits T{i}" if i else "Replayer submits a transfer anchored below activation",
                       s._replace(mempool=s.mempool | {i}))


# ---- the forging miner's window (§7.3, SPEC-155) ----------------------------------------
# Block arrivals one at a time, each the attacker's or the honest network's. The attacker
# found block h_a (arrival 0) and knows its hash; it may withhold it and the blocks it mines
# on it, release the private branch when it is longer than the public one and the public
# blocks it replaces are at most R (REORG_DEPTH_MAX), withhold again later, and include its
# forgery in a block of its own at height h_a + k with 1 <= k <= Wa on a branch holding its
# block h_a. Measured at the forgery's block: `n`, the arrivals since h_a was found, and `hn`,
# the honest arrivals among them; success when the forgery's block is on the public chain.
# Everyone else learns hash(h_a) when it is published; without withholding the forger's
# window is the Wa blocks every party has plus the one block it mined.

class WS(NamedTuple):
    pub: tuple        # public chain above h_a - 1: owners 'A'/'H'; pub[0] is height h_a
    fork: int         # private branch forks after pub[:fork]; -1: no private branch
    priv: tuple       # private blocks: 'A' or 'F' (the forgery's block)
    n: int
    hn: int
    at: tuple         # (n, hn) when the forgery was mined, () before


class Withhold:
    def __init__(self, name, *, Wa=3, R=2, NMAX=None, bound_hn=None):
        self.name, self.Wa, self.R = name, Wa, R
        self.NMAX = NMAX if NMAX is not None else 2 * Wa + 3
        bh = bound_hn if bound_hn is not None else Wa + R - 1
        self.bh = bh
        won = lambda s: bool(s.at) and "F" in s.pub
        # Arrivals in all are not bounded: the attacker's own blocks on branches it abandons
        # count as arrivals (time in which no honest block came); the window is measured in
        # honest blocks, which arrive whatever the attacker does.
        self.invariants = [
            ("ForgerWindowHonestBlocks", lambda s: not won(s) or s.at[1] <= bh),
        ]

    def init(self):
        yield WS((), 0, ("A",), 0, 0, ())

    def show(self, s):
        return (f"public above h_a-1: {''.join(s.pub) or '-'}; private: "
                f"{'none' if s.fork < 0 else ''.join(s.priv) + ' after ' + str(s.fork)}; arrivals={s.n} "
                f"honest={s.hn} forgery mined at (arrivals, honest)={s.at or '-'}")

    def anchored(self, branch):
        return bool(branch) and branch[0] == "A"

    def next(self, s):
        if s.n >= self.NMAX or (s.at and "F" in s.pub):
            return
        # an honest block on the public tip
        pub = s.pub + ("H",)
        fork, priv = s.fork, s.priv
        if fork >= 0 and len(pub) - fork > self.R:
            fork, priv = -1, ()                  # the private branch can no longer win
        t = s._replace(pub=pub, fork=fork, priv=priv, n=s.n + 1, hn=s.hn + 1)
        if self.anchored(t.pub) or (t.fork == 0 and t.priv):
            yield ("honest block", t)
        # an attacker block: on its private branch, or public; forgery or not
        for forge in ((False, True) if not s.at else (False,)):
            if s.fork >= 0:
                br = s.pub[:s.fork] + s.priv
                h = len(br)                      # the new block's offset above h_a
                if forge and not (self.anchored(br) and 1 <= h <= self.Wa):
                    continue
                yield ("attacker block (withheld)" + (", with the forgery" if forge else ""),
                       s._replace(priv=s.priv + ("F" if forge else "A",), n=s.n + 1,
                                  at=(s.n + 1, s.hn) if forge else s.at))
            else:
                h = len(s.pub)
                if forge and not (self.anchored(s.pub) and 1 <= h <= self.Wa):
                    continue
                yield ("attacker block (published)" + (", with the forgery" if forge else ""),
                       s._replace(pub=s.pub + ("F" if forge else "A",), n=s.n + 1,
                                  at=(s.n + 1, s.hn) if forge else s.at))
        # release the private branch (longer, and replacing at most R public blocks)
        if s.fork >= 0 and s.fork + len(s.priv) > len(s.pub) and len(s.pub) - s.fork <= self.R:
            yield ("release", s._replace(pub=s.pub[:s.fork] + s.priv, fork=-1, priv=()))
        # withhold again from the public tip
        if s.fork < 0 and self.anchored(s.pub):
            yield ("withhold from here", s._replace(fork=len(s.pub), priv=()))


CONFIGS = [
    dict(name="anchor/0.4: block hash in the transfer hash, no anchor below activation, mempool and wallet rules",
         model=lambda: Reorg("anchor/0.4"), expect=set()),
    dict(name="anchor/0.3.4 rules (root only, no activation bound): accepted without its anchor block",
         model=lambda: Reorg("anchor/0.3.4", rule="0.3.4", mempool=False),
         expect={"AcceptedOnlyWithAnchorBlock", "NoAnchorBelowActivation", "PaymentRecoverable"}),
    dict(name="anchor/0.4 without the wallet rule: a payment dropped by a reorganisation is lost",
         model=lambda: Reorg("anchor/no-remake", remake=False), expect={"PaymentRecoverable"}),
    dict(name="anchor/0.4 without the mempool rule: a dead transfer stays in the mempool, the wallet never makes it again",
         model=lambda: Reorg("anchor/no-mempool", mempool=False), expect={"PaymentRecoverable"}),
    dict(name="anchor/0.4.1 wallet rule (SPEC-159): dropped by the anchor block hash or expiry, waits below the anchor height; a valid payment can sit in no mempool until expiry (A-3)",
         model=lambda: Reorg("anchor/0.4.1", wallet="0.4.1"), expect={"WalletCanAct"}),
    dict(name="anchor/0.4.2 wallet rule (SPEC-165: the 0.4.1 rule with the A-3 fix, resubmit, re-make only when every version is dropped)",
         model=lambda: Reorg("anchor/0.4.1-resubmit", wallet="0.4.1", resubmit=True), expect=set()),
    dict(name="anchor/0.4.2 wallet rule against a node without the mempool rule (A-2 closed)",
         model=lambda: Reorg("anchor/0.4.1-nomempool", wallet="0.4.1", resubmit=True, mempool=False), expect=set()),
    dict(name="withhold/Wa 2, R 2: honest blocks before the forgery at most Wa + R - 1",
         model=lambda: Withhold("withhold/2-2", Wa=2, R=2, NMAX=9), expect=set()),
    dict(name="withhold/Wa 3, R 2", model=lambda: Withhold("withhold/3-2", Wa=3, R=2), expect=set()),
    dict(name="withhold/Wa 3, R 1", model=lambda: Withhold("withhold/3-1", Wa=3, R=1), expect=set()),
    dict(name="withhold/Wa 4, R 3", model=lambda: Withhold("withhold/4-3", Wa=4, R=3), expect=set()),
    dict(name="withhold/Wa 3, R 2: the bound is attained (Wa + R - 2 is violated)",
         model=lambda: Withhold("withhold/3-2-tight", Wa=3, R=2, bound_hn=3),
         expect={"ForgerWindowHonestBlocks"}),
    dict(name="withhold/Wa 3, R 0 (no withholding pays): Wa - 1 honest blocks, as without withholding",
         model=lambda: Withhold("withhold/3-0", Wa=3, R=0, bound_hn=2), expect=set()),
]
