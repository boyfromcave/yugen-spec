"""Tree: the bundle tree's proof count (spec 0.3.2 §15.2, §15.3, SPEC-109).

The states are every tree the shape limits allow (scaled): a sub-bundle of 1 to LMAX leaves, a
merge of 1 to AMAX children, root depth at most DMAX (a sub-bundle has depth 0, a merge one more
than its deepest child). There are no transitions: each tree is an initial state and the
properties are checked on each.

  proofs (BC-2, BC-4)   a sub-bundle of n leaves counts 1 + n, a merge 1 + its children's
  node rule (B1)        refuse a tree of more than TMAX transfers; since 0.3.2 also a root count
                        above MAXP (rule="0.3.2"); rule="0.3.1" has no proof bound
Properties:
  ProofCountIsLeavesPlusNodes        the recurrence counts every proof: leaves, sub-bundles,
                                     merges
  CertifiedRowsCoverEveryAcceptedTree  every tree the node accepts holds at most CERT proofs (the
                                     count the soundness rows are certified for; SPEC-109 sets
                                     CERT = MAXP); 0.3.1 accepts trees above it (step 0.6's reason)
  BoundAdmitsSubBundlesOfS           every tree within TMAX whose sub-bundles all hold at least
                                     S leaves is accepted (the text: sub-bundles of 8 or more)
  EveryTreeWithinTransfersAccepted   (expected to fail under 0.3.2: the bound refuses trees of
                                     small sub-bundles near the transfer total, as the text says)
  ChildCountBelowRange               every node's count is below RANGE (BC-3's range check never
                                     refuses an honest child)
`functional_checks` computes the figures §15.2 states at the real limits.
"""

from typing import NamedTuple


class Tree:
    def __init__(self, name, *, rule="0.3.2", LMAX=3, AMAX=3, DMAX=2, TMAX=7, MAXP=11, CERT=11,
                 S=2, RANGE=64, invariants=None):
        self.name, self.rule = name, rule
        self.LMAX, self.AMAX, self.DMAX, self.TMAX = LMAX, AMAX, DMAX, TMAX
        self.MAXP, self.CERT, self.S, self.RANGE = MAXP, CERT, S, RANGE
        allp = [
            ("ProofCountIsLeavesPlusNodes", lambda t: proofs(t) == leaves(t) + nodes(t)),
            ("CertifiedRowsCoverEveryAcceptedTree", lambda t: not self.accepts(t) or proofs(t) <= CERT),
            ("BoundAdmitsSubBundlesOfS",
             lambda t: not (leaves(t) <= TMAX and minsb(t) >= S) or self.accepts(t)),
            ("EveryTreeWithinTransfersAccepted", lambda t: leaves(t) > TMAX or self.accepts(t)),
            ("ChildCountBelowRange", lambda t: maxcount(t) < RANGE),
        ]
        self.invariants = [p for p in allp if invariants is None or p[0] in invariants]

    def accepts(self, t):
        ok = leaves(t) <= self.TMAX
        if self.rule == "0.3.2":
            ok = ok and proofs(t) <= self.MAXP
        return ok

    def init(self):
        yield from trees(self.LMAX, self.AMAX, self.DMAX)

    def next(self, t):
        return ()

    def show(self, t):
        return f"{fmt(t)}: transfers {leaves(t)}, proofs {proofs(t)}, accepted {self.accepts(t)}"


def trees(LMAX, AMAX, DMAX):
    by_depth = [[("s", n) for n in range(1, LMAX + 1)]]
    for d in range(1, DMAX + 1):
        below = [t for lvl in by_depth for t in lvl]
        new = []

        def seqs(k):
            if k == 0:
                yield ()
                return
            for rest in seqs(k - 1):
                for c in below:
                    yield rest + (c,)
        for k in range(1, AMAX + 1):
            for cs in seqs(k):
                if max(depth(c) for c in cs) == d - 1:
                    new.append(("m", cs))
        by_depth.append(new)
    return [t for lvl in by_depth for t in lvl]


def depth(t):
    return 0 if t[0] == "s" else 1 + max(depth(c) for c in t[1])


def proofs(t):
    return 1 + t[1] if t[0] == "s" else 1 + sum(proofs(c) for c in t[1])


def leaves(t):
    return t[1] if t[0] == "s" else sum(leaves(c) for c in t[1])


def nodes(t):
    return 1 if t[0] == "s" else 1 + sum(nodes(c) for c in t[1])


def minsb(t):
    return t[1] if t[0] == "s" else min(minsb(c) for c in t[1])


def maxcount(t):
    return proofs(t) if t[0] == "s" else max([proofs(t)] + [maxcount(c) for c in t[1]])


def fmt(t):
    return f"sub({t[1]})" if t[0] == "s" else "merge(" + ", ".join(fmt(c) for c in t[1]) + ")"


def most_proofs(T, smin, L=16, A=16, D=3):
    """The most proofs a tree within the limits holds with at most T transfers and sub-bundles
    of at least smin leaves: as many sub-bundles as fit (each of smin leaves, the rest of the
    leaves anywhere), and as many merges as levels of arity A allow above them."""
    best = 0
    nmax = min(A ** D, T // smin)
    for nsb in (nmax,):
        lv = min(T, nsb * L)
        merges, below = 0, nsb
        for lvl in range(D, 0, -1):
            m = min(below, A ** (lvl - 1))
            merges += m
            below = m
        best = max(best, lv + nsb + merges)
    return best


def functional_checks():
    out = []
    # §15.2's figures at the real limits (L = A = 16, D = 3, 16,384 transfers, 20,000 proofs).
    shape = 16 ** 4 + 16 ** 3 + 16 ** 2 + 16 + 1
    within = most_proofs(16384, 1)
    of8 = most_proofs(16384, 8)
    tree_16_16_8 = 16384 + 2048 + 128 + 8 + 1
    out.append(("tree/§15.2 figures: 69,905 by shape, 20,753 within the total, 18,705 with "
                "sub-bundles of 8, 18,569 under merges of 16, 16, 8",
                (shape, within, of8, tree_16_16_8) == (69905, 20753, 18705, 18569),
                f"computed {shape}, {within}, {of8}, {tree_16_16_8}; MAX_TREE_PROOFS 20,000 admits "
                f"sub-bundles of 8 or more ({of8} <= 20000) and refuses 20,001 to {within}"))
    out.append(("tree/BC-3 range check: every honest count is below 2^17, a sum of 16 below 2^32",
                shape < 2 ** 17 and 16 * (2 ** 17 - 1) + 1 < 2 ** 32, f"{shape} < {2 ** 17}"))
    # the closed form agrees with enumeration at the scaled limits
    m = Tree("x")
    ts = list(m.init())
    for s in (1, 2, 3):
        enum = max(proofs(t) for t in ts if leaves(t) <= m.TMAX and minsb(t) >= s)
        cf = most_proofs(m.TMAX, s, L=m.LMAX, A=m.AMAX, D=m.DMAX)
        out.append((f"tree/most_proofs closed form = enumeration (TMAX 7, sub-bundles >= {s})",
                    enum == cf, f"enumeration {enum}, closed form {cf}"))
    return out


# Scaled: LMAX 3, AMAX 3, DMAX 2, TMAX 7. Most proofs within 7 transfers: 7 + 7 + 3 + 1 = 18 with
# sub-bundles of 1 (enumerated); with sub-bundles of at least 2: 7 + 3 + 3 + 1 = 14 -> MAXP 14
# plays the role of 20,000 (admits every tree of sub-bundles of 2 or more, refuses smaller ones).
CONFIGS = [
    dict(name="tree/spec 0.3.1: no proof bound, the certified count is exceeded (step 0.6)",
         model=lambda: Tree("tree/0.3.1", rule="0.3.1", MAXP=14, CERT=14),
         expect={"CertifiedRowsCoverEveryAcceptedTree"}),
    dict(name="tree/spec 0.3.2: MAX_TREE_PROOFS, rows certified for it (SPEC-109)",
         model=lambda: Tree("tree/0.3.2", MAXP=14, CERT=14),
         expect={"EveryTreeWithinTransfersAccepted"}),
    dict(name="tree/spec 0.3.2 with the bound below the sub-bundles-of-S figure",
         model=lambda: Tree("tree/low", MAXP=13, CERT=13),
         expect={"EveryTreeWithinTransfersAccepted", "BoundAdmitsSubBundlesOfS"}),
]
