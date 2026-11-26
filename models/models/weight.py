"""Weight: spec 0.3 §16.2 block weight rules W1 to W5 with the leaf reservation.

A miner fills a block with bundle transactions (each: bytes in the block, and the bytes of its
two proofs), and possibly a recursion canary claim (§13.2.2: one bundle proof). After every
step the block must satisfy W1 to W5. Checked in every reachable block:
  LeafStillFits              adding a worst-case leaf transfer (bytes LB, proofs LP with
                             LB + LP = LR) keeps W1 to W5: the reservation's promise
  RecursionClaimIncludable   a block holding a recursion claim whose proof is at PM
                             (PROOF_BYTES_MAX) is valid
Scaled: block bytes BB, block weight W, reserve LR, proof limit PM.

Rules:
  rules="spec"  W1 to W5 as written; W4 bounds every leaf transfer transaction "canary
                claims included"
  rules="fix"   W5 also bounds the bundles' bytes by BB - LB (a byte reserve beside the weight
                reserve); a recursion claim is bounded by W5 with the bundles, not by W4
"""

from typing import NamedTuple


class WB(NamedTuple):
    bb: int     # bytes of the bundles (and recursion claims) in the block
    bw: int     # their weight
    rc: bool    # a recursion claim is in the block


class Weight:
    def __init__(self, name, *, rules="fix", BB=20, W=40, LR=12, PM=14, LB=2, LP=10,
                 menu=((6, 4), (10, 2), (3, 14)), rclaim=(1, 14)):
        self.name, self.rules = name, rules
        self.BB, self.W, self.LR, self.PM, self.LB, self.LP = BB, W, LR, PM, LB, LP
        self.menu, self.rclaim = menu, rclaim
        self.invariants = [
            ("LeafStillFits", self.leaf_fits),
            ("RecursionClaimIncludable", lambda s: self.valid(WB(0, 0, False), self.rclaim, "rc") is not None),
        ]

    def init(self):
        yield WB(0, 0, False)

    def show(self, s):
        return f"bundle bytes={s.bb} bundle weight={s.bw} recursion claim={s.rc}"

    def valid(self, s, tx, kind, leaf=None):
        """Block s plus tx of kind "bundle" | "rc"; leaf = (bytes, weight) of leaf transactions."""
        b, p = tx
        if p > self.PM:                                     # W1 (a bundle's two proofs: each <= PM)
            return None
        lb, lw = leaf or (0, 0)
        nb, nw = s.bb + b, s.bw + b + p
        if nb + lb > self.BB:                               # W2
            return None
        if nw + lw > self.W:                                # W3
            return None
        if kind == "rc" and self.rules == "spec" and b + p > self.LR:   # W4, canary claims included
            return None
        if lw > self.LR:                                    # W4 for the leaf
            return None
        if nw > self.W - self.LR:                           # W5
            return None
        if self.rules == "fix" and nb > self.BB - self.LB:  # W5, bytes
            return None
        return WB(nb, nw, s.rc or kind == "rc")

    def leaf_fits(self, s):
        return self.valid(s, (0, 0), "bundle", (self.LB, self.LB + self.LP)) is not None

    def next(self, s):
        for tx in self.menu:
            t = self.valid(s, tx, "bundle")
            if t is not None:
                yield (f"add a bundle of {tx[0]} bytes and {tx[1]} proof bytes", t)
        if not s.rc:
            t = self.valid(s, self.rclaim, "rc")
            if t is not None:
                yield ("add a recursion canary claim", t)


CONFIGS = [
    dict(name="weight/spec 0.3: bundles fill block bytes; recursion claim over W4 (W-1, W-2)",
         model=lambda: Weight("weight/spec", rules="spec"),
         expect={"LeafStillFits", "RecursionClaimIncludable"}),
    dict(name="weight/fixed: byte reserve, recursion claim under W5",
         model=lambda: Weight("weight/fixed", rules="fix"),
         expect=set()),
]


def functional_checks():
    """The two findings at the specification's own values (§16.2)."""
    BB, W, LR, PM = 2_000_000, 4_000_000, 1_150_000, 1_835_008
    leaf_bytes = 3_588 + 13_868            # the reserve's own breakdown, proofs excluded
    bundle_bytes, bundle_proofs = BB - 10_000, 2 * 400_000
    w5 = bundle_bytes + bundle_proofs <= W - LR
    w2_leaf = bundle_bytes + leaf_bytes <= BB
    rc_weight = 1_000 + PM                 # a recursion claim: a small transaction and one proof
    return [
        ("weight/at spec values: bundles within W5 leave no byte room for a leaf (W-1)",
         w5 and not w2_leaf,
         f"bundles {bundle_bytes} bytes + {bundle_proofs} proof bytes satisfy W5 "
         f"({bundle_bytes + bundle_proofs} <= {W - LR}); a leaf of {leaf_bytes} bytes then "
         f"breaks W2 ({bundle_bytes + leaf_bytes} > {BB})"),
        ("weight/at spec values: a recursion claim with a proof at PROOF_BYTES_MAX breaks W4 (W-2)",
         rc_weight > LR,
         f"{rc_weight} > LEAF_RESERVE {LR}"),
    ]
