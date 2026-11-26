"""Separation: every Keccak-based call of spec 0.3.2 §3 against every other (SPEC-61, SPEC-110).

A call is a padded byte string of a Keccak[512] sponge (rate 136): its domain byte (SHAKE256
0x1f, SHA3-256 0x06, Keccak-256 0x01) at offset n (the input length), zeros, and 0x80 at the
last byte of its last block. Two calls of the same sponge give equal outputs for different
calls only by a collision unless their padded strings can be equal. Each byte of a call's input
is one of:
  fixed         a constant of the call (framing prefix, LE64 length, label, tag, padding)
  uncontrolled  a value nobody chooses (a key, a tree root, an internal ML-KEM value)
  chosen        any value a caller or an adversary may choose (conservative default)
Two calls can coincide iff no byte is fixed in both with different values. A coincidence is
  accepted when it needs at least 12 fixed bytes (96 bits) to fall on uncontrolled bytes (the
  margin §3.3 accepts for variable entries against the leaf hash and ML-KEM), or it is the one
  documented coincidence (Falcon hash-to-point and a variable call on 92 bytes, SPEC-51);
  otherwise it is a violation.

Two models:
  Padding    every pair of (domain, length) of equal padded length, and the raw transcript-start
             permutation input of system A (Appendix A.1): distinct pairs differ in a fixed byte
             (§3.3's argument, checked rather than assumed). Python compares at the three
             positions where padding can differ; TLA compares every overlapping position.
  Content    every pair of calls of the same domain and length (the registry of §3.2 parsed
             from the specification, variable entries at every length, the tree nodes, Falcon,
             ML-KEM, system A's Keccak-256 and unframed leaf hash): no unaccepted coincidence.
Configurations: the registry as written (clean), and the registry with one fixed entry given the
reserved body length 304 (the leaf hash then coincides through 4 uncontrolled bytes only).
"""

import os
import re
import subprocess

DOM = {"shake": 0x1F, "sha3": 0x06, "kec": 0x01}
NMAX = 1223            # every input up to nine blocks; the longest registered call is 1,192
SPEC_DIR = os.environ.get("YUGEN_SPEC", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
SPEC_REV = "01058da"


def registry():
    """(id, mode, body length or None) from §3.2 of the specification at SPEC_REV."""
    r = subprocess.run(["git", "-C", SPEC_DIR, "show", f"{SPEC_REV}:spec/yugen-protocol.md"],
                       capture_output=True, text=True)
    if r.returncode == 0:
        text = r.stdout
    else:  # published history starts after SPEC_REV: read the specification in the tree
        text = open(os.path.join(SPEC_DIR, "spec", "yugen-protocol.md"), encoding="utf-8").read()
    sec = text[text.index("### 3.2 Registry"):text.index("Identifiers not in this table")]
    out = []
    for m in re.finditer(r"^\| `0x([0-9a-f]{2})` \| `[^`]+` \| (fixed|keyed|variable|tree node) \| ([0-9—]+) \|",
                         sec, re.M):
        i, mode, ln = int(m.group(1), 16), m.group(2), m.group(3)
        out.append((i, mode, None if ln == "—" else int(ln)))
    return out


def padded_len(n):
    return 136 * (n // 136 + 1)


# ---- the padding model ---------------------------------------------------------------------
def pad_byte(dom, n, p):
    """The padding byte of a (dom, n) call at position p >= n, or None if p < n."""
    P = padded_len(n)
    if p < n:
        return None
    b = 0
    if p == n:
        b |= DOM[dom]
    if p == P - 1:
        b |= 0x80
    return b


def raw_byte(p):
    return 0 if 64 <= p < 136 else None


class Padding:
    """States: unordered pairs of calls ((dom, n) or "raw") of equal padded length."""

    def __init__(self, name, nmax=271):
        self.name, self.nmax = name, nmax
        self.invariants = [("PaddingSeparatesDistinctCalls", self.separated)]

    def calls(self):
        out = [("raw",)]
        for d in DOM:
            for n in range(self.nmax + 1):
                out.append((d, n))
        return out

    def plen(self, c):
        return 136 if c[0] == "raw" else padded_len(c[1])

    def init(self):
        cs = self.calls()
        for i, x in enumerate(cs):
            for y in cs[i + 1:]:
                if self.plen(x) == self.plen(y):
                    yield (x, y)

    def next(self, s):
        return ()

    def byte(self, c, p):
        return raw_byte(p) if c[0] == "raw" else pad_byte(c[0], c[1], p)

    def separated(self, s):
        x, y = s
        P = self.plen(x)
        cand = {P - 1}
        for c in (x, y):
            if c[0] != "raw":
                cand.add(c[1])
        if "raw" in (x[0], y[0]):
            cand |= set(range(64, 136))
        for p in cand:
            a, b = self.byte(x, p), self.byte(y, p)
            if a is not None and b is not None and a != b:
                return True
        return False

    def show(self, s):
        return f"{s[0]} vs {s[1]}"


# ---- the content model ---------------------------------------------------------------------
def framed(i, mode, L, body_unc=()):
    fix = {0: 0x59, 1: 0x67, 2: 0x00, 3: i}
    return fix, {4 + p for p in body_unc}


def classes(reg):
    """(name, dom, n, fixed {pos: byte}, uncontrolled positions)."""
    out = []
    for (i, mode, L) in reg:
        if mode in ("fixed", "keyed"):
            fix, unc = framed(i, mode, L, range(32) if mode == "keyed" else ())
            out.append((f"framed 0x{i:02x} {mode} {L}", "shake", 4 + L, fix, frozenset(unc)))
        elif mode == "variable":
            for ln in range(0, NMAX - 12 + 1):
                fix = {0: 0x59, 1: 0x67, 2: 0x00, 3: i}
                for k in range(8):
                    fix[4 + k] = (ln >> (8 * k)) & 0xFF
                out.append((f"variable 0x{i:02x} on {ln}", "shake", 12 + ln, fix, frozenset()))
        else:  # tree node: children first, then Yg 00 id level; SHA3-256
            k = (L - 1) // 32
            base = 32 * k
            fix = {base: 0x59, base + 1: 0x67, base + 2: 0x00, base + 3: i}
            out.append((f"tree node 0x{i:02x}", "sha3", L + 4, fix, frozenset()))
    lab = lambda s: {p: ord(ch) for p, ch in enumerate(s)}
    out.append(("falcon key", "shake", 48, lab("YugenFalconKeyV1"), frozenset(range(16, 48))))
    sig = lab("YugenFalconSigV1")
    sig[16] = 0x0F
    sig.update({17 + p: ord(ch) for p, ch in enumerate("YugenTransferV1")})
    out.append(("falcon sig", "shake", 64, sig, frozenset()))
    out.append(("falcon hash-to-point", "shake", 104, {}, frozenset()))
    out.append(("ml-kem H(ek)", "sha3", 1184, {}, frozenset()))
    out.append(("ml-kem PRF_eta", "shake", 33, {}, frozenset(range(32))))
    out.append(("ml-kem J", "shake", 1120, {}, frozenset(range(32))))
    for mode in ("mode0", "mode1"):
        tag = f"YugenProofA-wallet-{mode}-v0"
        out.append((f"system A leaf hash {mode}", "shake", 308,
                    {281 + p: ord(ch) for p, ch in enumerate(tag)}, frozenset(range(32))))
    for n in range(NMAX + 1):
        out.append((f"system A keccak-256 on {n}", "kec", n, {}, frozenset()))
    return out


ACCEPTED = {frozenset({"falcon hash-to-point", "variable on 92"})}


def verdict(x, y):
    """'separated', 'accepted' or 'VIOLATION' for two calls of the same domain and length."""
    fx, fy = x[3], y[3]
    for p in fx.keys() & fy.keys():
        if fx[p] != fy[p]:
            return "separated"
    luck = sum(1 for p in fx if p in y[4] and p not in fy) + sum(1 for p in fy if p in x[4] and p not in fx)
    if luck >= 12:
        return "accepted"
    gen = lambda c: re.sub(r"variable 0x.. ", "variable ", c[0])
    if frozenset({gen(x), gen(y)}) in ACCEPTED:
        return "accepted"
    return "VIOLATION"


class Content:
    def __init__(self, name, extra=()):
        self.name = name
        self.reg = registry() + list(extra)
        self.cls = classes(self.reg)
        self.byname = {c[0]: c for c in self.cls}
        self.invariants = [("NoCoincidenceThroughChosenBytes",
                            lambda s: verdict(self.byname[s[0]], self.byname[s[1]]) != "VIOLATION")]

    def init(self):
        buckets = {}
        for c in self.cls:
            buckets.setdefault((c[1], c[2]), []).append(c)
        for cs in buckets.values():
            for i, x in enumerate(cs):
                for y in cs[i + 1:]:
                    yield (x[0], y[0])

    def next(self, s):
        return ()

    def show(self, s):
        return f"{s[0]} vs {s[1]}: {verdict(self.byname[s[0]], self.byname[s[1]])}"


def functional_checks():
    reg = registry()
    lens = [L for (_, m, L) in reg if m in ("fixed", "keyed")]
    out = [("separation/§3.2: no fixed or keyed entry has the reserved body length 304",
            304 not in lens, f"{len(reg)} registry entries parsed at {SPEC_REV}")]
    # the padding lemma over every length up to NMAX, at the three positions that can differ
    m = Padding("full", nmax=NMAX)
    n = bad = 0
    for s in m.init():
        n += 1
        bad += 0 if m.separated(s) else 1
    out.append((f"separation/padding over every length up to {NMAX} (three-position check)",
                bad == 0, f"{n} pairs of equal padded length, {bad} not separated"))
    return out


CONFIGS = [
    dict(name="separation/padding: SHAKE256, SHA3-256, Keccak-256 and the raw block, two blocks",
         model=lambda: Padding("separation/padding"), expect=set()),
    dict(name="separation/content: §3.2 registry and the registered calls of §3.3 (0.3.2)",
         model=lambda: Content("separation/0.3.2"), expect=set()),
    dict(name="separation/content: a fixed entry given the reserved length 304",
         model=lambda: Content("separation/304", extra=((0x91, "fixed", 304),)),
         expect={"NoCoincidenceThroughChosenBytes"}),
]
