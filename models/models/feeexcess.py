"""FeeExcess: yugen-spec 0.4.2 SPEC-167 (§13.3.5, the lead architect's ruling on option (v)):
a block's fee income above kf is paid up to af more, within K - G, and that excess is counted to
G, as the block's last step on G, and so to the trailing gross outflow the maturity-doubling
trigger reads.

Two models, each in units (K 8, Ks 2, kf 1, af 2 = floor(floor(8 * 500 / 1000) / 2), windows of
Wn = 2 blocks, tau 1, base maturity M unpaused blocks, MATURITY_DOUBLE_PERMILLE 50 against the
pool balance B; the excess of a full window, af * Wn = K / 2, is 62.5 permille of the value cap,
as at the provisional values, so the excess alone exceeds 50 permille of any B up to the cap).

Trigger reading (both models): an output's maturity is 2M when the gross outflow of the Wn
blocks before its block exceeds MATURITY_DOUBLE_PERMILLE of B at its creation; a served queue
entry is created when it is served. (The specification does not say whether the output's own
block counts; see the findings, M-2.) trigger="0.4.2": the excess counts (SPEC-167);
trigger="withdrawals": the proposed fix, the trigger reads withdrawals only (the excess still
counts to G).

Model FeeQueue (honest withdrawal queueing). Per unpaused block: the window's totals reset at
its first block; the queue is served in order while the head fits G + a <= K; the block's
transactions (at most one honest withdrawal, amount 1 or 7, NH in all; optionally a queue
stuffer's withdrawal of 7 first, NA in all); then the fee outflow on the block's fee income x
(any of XS: honest load and a miner's own fees, any miner). Paused blocks (the miners' signal,
at most PMAX): nothing happens and no maturity clock runs. Properties:
  HonestDelayBounded       an honest withdrawal applied with `ahead` queue entries before it is
                           spendable within Wn * (ahead + 1) + 2M unpaused blocks of its
                           application (no starvation: the head is served at every window's
                           first unpaused block)
  MaturityDoubledOnlyByWithdrawals
                           an honest output is given 2M only when withdrawals alone exceed the
                           trigger (the fee excess alone never doubles an honest exit)

Model FeeForger (the forger who broke both proof systems, as miner). After the break the forger
withdraws forged amounts (1: immediate within Ks, 2: maturing) and adds fee-only transfers whose
fee income x it is paid as the miner (base, and excess within K - G); everything it is paid
matures and is voided at the freeze (a block start of its choice); paused blocks as above; the
forger may also pay fees to itself to move the trigger. Properties:
  ExtractionWithinStatedBound  §13.3.5's bound with base M (E'' counted in unpaused blocks)
  ExtractionWithinWindowCaps   (K + Kf) per window touched
"""

from typing import NamedTuple

CONFIGS = []


class Q(NamedTuple):
    h: int
    u: int              # unpaused blocks so far
    win: int
    G: int
    I: int
    B: int
    queue: tuple        # (owner, amount, ahead, arrival_u); owner 0: the stuffer
    pend: tuple         # (owner, spend_at_u, ahead, arrival_u, doubled, by_withdrawals)
    trail: tuple        # last Wn blocks: (withdrawn, excess)
    nh: int
    na: int
    pauses: int
    bad: tuple          # honest entries done: (owner, delay, ahead, doubled, by_withdrawals)


class FeeQueue:
    def __init__(self, name, *, H=8, Wn=2, K=8, Ks=2, tau=1, kf=1, af=2, M=1, DP=50, B0=60,
                 XS=(0, 1, 3), AMTS=(1, 7), NH=2, NA=0, PMAX=1, trigger="0.4.2"):
        self.name = name
        self.H, self.Wn, self.K, self.Ks, self.tau, self.kf, self.af, self.M = H, Wn, K, Ks, tau, kf, af, M
        self.DP, self.B0, self.XS, self.AMTS, self.NH, self.NA, self.PMAX = DP, B0, XS, AMTS, NH, NA, PMAX
        self.trigger = trigger
        self.invariants = [
            ("HonestDelayBounded", self.delay_ok),
            ("MaturityDoubledOnlyByWithdrawals", self.doubling_ok),
        ]

    def init(self):
        yield Q(0, 0, 0, 0, 0, self.B0, (), (), tuple((0, 0) for _ in range(self.Wn)), 0, 0, 0, ())

    def show(self, s):
        return (f"h={s.h} unpaused={s.u} window={s.win} G={s.G} I={s.I} B={s.B} queue={list(s.queue)} "
                f"maturing={list(s.pend)} trailing={list(s.trail)} done={list(s.bad)}")

    # ---- properties ----------------------------------------------------------------------
    def limit(self, ahead):
        return self.Wn * (ahead + 1) + 2 * self.M

    def delay_ok(self, s):
        for o, a, ahead, au in s.queue:
            if o and s.u - au > self.limit(ahead):
                return False
        for o, sp, ahead, au, d, w in s.pend:
            if o and s.u - au > self.limit(ahead):
                return False
        return all(dl <= self.limit(ahead) for o, dl, ahead, d, w in s.bad)

    def doubling_ok(self, s):
        return all((not d) or w for o, sp, ahead, au, d, w in s.pend if o) and \
            all((not d) or w for o, dl, ahead, d, w in s.bad)

    # ---- the rules -----------------------------------------------------------------------
    def maturity(self, s, Bs):
        """Bs: B at the start of the block (yugen-spec 0.4.3 SPEC-171); the 0.4.2 and
        "withdrawals" configurations read B at the output's creation, as before."""
        wd = sum(t[0] for t in s.trail)
        ex = sum(t[1] for t in s.trail)
        reads = wd + (ex if self.trigger == "0.4.2" else 0)
        B = Bs if self.trigger == "0.4.3" else s.B
        doubled = reads * 1000 > B * self.DP
        by_wd = wd * 1000 > B * self.DP
        return (2 * self.M if doubled else self.M), doubled, by_wd

    def next(self, s):
        if s.h >= self.H:
            return
        idx = s.h // self.Wn
        if s.pauses < self.PMAX:
            yield ("paused block", s._replace(h=s.h + 1, win=idx, G=0 if idx != s.win else s.G,
                                              I=0 if idx != s.win else s.I, pauses=s.pauses + 1,
                                              trail=s.trail[1:] + ((0, 0),)))
        u = s.u + 1
        t = s._replace(u=u, win=idx, G=0 if idx != s.win else s.G, I=0 if idx != s.win else s.I)
        # outputs whose maturity ended become spendable at this block
        done = list(t.bad)
        keep = []
        for o, sp, ahead, au, d, w in t.pend:
            if sp <= u:
                if o:
                    done.append((o, u - au, ahead, d, w))
            else:
                keep.append((o, sp, ahead, au, d, w))
        t = t._replace(pend=tuple(keep), bad=tuple(sorted(done)))
        # queue service
        wd_block = 0
        q = list(t.queue)
        pend = list(t.pend)
        G = t.G
        while q and G + q[0][1] <= self.K:
            o, a, ahead, au = q.pop(0)
            G += a
            wd_block += a
            m, d, w = self.maturity(t, s.B)
            pend.append((o, u + m, ahead, au, d, w))
        t = t._replace(queue=tuple(q), pend=tuple(pend), G=G)
        # transactions: the stuffer's withdrawal first, then the honest one
        opts_a = [(None, t)]
        if t.na < self.NA:
            opts_a.append(("a queue stuffer withdraws 7", self.withdraw(t, 0, 7, u, s.B)))
        for la, ta in opts_a:
            opts_h = [(None, ta)]
            if ta.nh < self.NH:
                for a in self.AMTS:
                    opts_h.append((f"an honest withdrawal of {a}", self.withdraw(ta, ta.nh + 1, a, u, s.B)))
            for lh, th in opts_h:
                wd = wd_block + (th.G - t.G)
                for x in self.XS:
                    p0 = min(x, self.kf)
                    e = max(0, min(x - p0, self.af, self.K - th.G))
                    nt = th._replace(G=th.G + e, B=th.B - x, h=s.h + 1,
                                     trail=th.trail[1:] + ((wd, e),))
                    labs = [l for l in (la, lh) if l] + [f"fee income {x}: base {p0}, excess {e} (G {th.G + e})"]
                    yield (f"block {s.h}: " + ", ".join(labs), nt)

    def withdraw(self, t, owner, a, u, Bs):
        cnt = dict(nh=t.nh + (1 if owner else 0), na=t.na + (0 if owner else 1))
        if t.G + a > self.K:
            return t._replace(queue=t.queue + ((owner, a, len(t.queue), u),), B=t.B - a, **cnt)
        if a <= self.tau and t.I + a <= self.Ks:
            bad = t.bad + (((owner, 0, 0, False, False),) if owner else ())
            return t._replace(G=t.G + a, I=t.I + a, B=t.B - a, bad=tuple(sorted(bad)), **cnt)
        m, d, w = self.maturity(t, Bs)
        return t._replace(G=t.G + a, B=t.B - a, pend=t.pend + ((owner, u + m, 0, u, d, w),), **cnt)


def queue_delays(model):
    """Explore every state; the largest delay (unpaused blocks from application to spendable) of
    an honest withdrawal by `ahead`, and whether any was doubled by the excess alone."""
    import mc
    best, seen, stack = {}, set(), list(model.init())
    while stack:
        s = stack.pop()
        if s in seen:
            continue
        seen.add(s)
        for o, dl, ahead, d, w in s.bad:
            best[ahead] = max(best.get(ahead, 0), dl)
        stack.extend(t for _, t in model.next(s))
    return best, len(seen)


def classified_delays(model):
    """Largest delay of an honest withdrawal by (queued, doubled, ahead): queued when its delay
    exceeds the maturity it was given (it waited for service)."""
    import mc
    best, seen, stack = {}, set(), list(model.init())
    while stack:
        s = stack.pop()
        if s in seen:
            continue
        seen.add(s)
        for o, dl, ahead, d, w in s.bad:
            m = 2 * model.M if d else model.M
            if dl == 0:
                continue        # immediate
            k = (dl > m, d, ahead)
            best[k] = max(best.get(k, 0), dl)
        stack.extend(t for _, t in model.next(s))
    return best, len(seen)


CONFIGS += [
    dict(name="fee excess/0.4.2 honest queueing: excess, load, any miner's own fees, pause; delay bounded; the excess alone doubles M (M-1)",
         model=lambda: FeeQueue("fq/0.4.2"), expect={"MaturityDoubledOnlyByWithdrawals"}),
    dict(name="fee excess/0.4.2 honest queueing with a queue stuffer (money attacker): delay bounded per entry ahead",
         model=lambda: FeeQueue("fq/0.4.2-stuff", NA=1, NH=1, H=8), expect={"MaturityDoubledOnlyByWithdrawals"}),
    dict(name="fee excess/M-1 fix: the trigger reads withdrawals only; delay bounded, no doubling by the excess",
         model=lambda: FeeQueue("fq/fix", trigger="withdrawals"), expect=set()),
    dict(name="fee excess/0.4.3 (SPEC-170, SPEC-171): trigger less the excess over the blocks before, B at the block's start; delay bounded, no doubling by the excess",
         model=lambda: FeeQueue("fq/0.4.3", trigger="0.4.3"), expect=set()),
    dict(name="fee excess/0.4.3 with a queue stuffer's entry ahead: delay bounded per entry ahead, no doubling by the excess",
         model=lambda: FeeQueue("fq/0.4.3-stuff", NA=1, NH=1, H=8, trigger="0.4.3"), expect=set()),
]


# ==========================================================================================
class Fz(NamedTuple):
    h: int
    u: int
    forgeH: int
    f: int              # freeze height (-1: none)
    win: int
    G: int
    I: int
    B: int
    pend: tuple         # (created_h, spend_at_u, amount)
    trail: tuple
    paused: frozenset   # heights of paused blocks
    extracted: int


class FeeForger:
    def __init__(self, name, *, H=6, Wn=2, K=8, Ks=2, tau=1, kf=1, af=2, M=2, DP=50, B0=60, XS=(0, 1, 3),
                 TPB=2, PMAX=1, trigger="0.4.2"):
        self.name = name
        self.H, self.Wn, self.K, self.Ks, self.tau, self.kf, self.af, self.M = H, Wn, K, Ks, tau, kf, af, M
        self.Kf = kf * Wn
        self.DP, self.B0, self.XS, self.TPB, self.PMAX, self.trigger = DP, B0, XS, TPB, PMAX, trigger
        self.invariants = [
            ("ExtractionWithinStatedBound", lambda s: s.extracted <= self.bound(s)),
            ("ExtractionWithinWindowCaps", lambda s: s.extracted <= self.caps(s)),
        ]

    def init(self):
        yield Fz(0, 0, -1, -1, 0, 0, 0, self.B0, (), tuple((0, 0) for _ in range(self.Wn)), frozenset(), 0)

    def show(self, s):
        return (f"h={s.h} break={s.forgeH} freeze={s.f} window={s.win} G={s.G} I={s.I} B={s.B} "
                f"maturing={list(s.pend)} trailing={list(s.trail)} paused={sorted(s.paused)} extracted={s.extracted}")

    def nw(self, a, b):
        return (b - 1) // self.Wn - a // self.Wn + 1 if b > a else 0

    def matures_by(self, s, c, E):
        """An output created at c with base maturity M is spendable at or before E (unpaused
        blocks after c, up to and including E)."""
        return sum(1 for y in range(c + 1, E + 1) if y not in s.paused) >= self.M

    def spans(self, s):
        a = s.forgeH
        E = s.h if s.f < 0 else min(s.f, s.h)
        cands = [c for c in range(a, E + 1) if self.matures_by(s, c, E)]
        Em = min(E + 1, max(cands) + 1) if cands else a
        return a, E, Em

    def bound(self, s):
        if s.forgeH < 0:
            return 0
        a, E, Em = self.spans(s)
        return self.Ks * self.nw(a, E + 1) + (self.K - self.Ks + self.Kf) * self.nw(a, Em)

    def caps(self, s):
        if s.forgeH < 0:
            return 0
        a, E, _ = self.spans(s)
        return (self.K + self.Kf) * self.nw(a, E + 1)

    def maturity(self, s):
        wd = sum(t[0] for t in s.trail)
        ex = sum(t[1] for t in s.trail)
        reads = wd + (ex if self.trigger == "0.4.2" else 0)
        return 2 * self.M if reads * 1000 > s.B * self.DP else self.M

    def next(self, s):
        if s.h >= self.H or s.f >= 0:
            return
        idx = s.h // self.Wn
        reset = idx != s.win
        base = s._replace(win=idx, G=0 if reset else s.G, I=0 if reset else s.I)
        freezes = (False, True) if s.forgeH >= 0 else (False,)
        for fr in freezes:
            if fr:
                u1 = s.u + 1
                yield (f"freeze by a transaction of block {s.h}: what matured is spent first, the rest voided",
                       base._replace(f=s.h, u=u1, pend=(),
                                     extracted=s.extracted + sum(a for c, sp, a in s.pend if sp <= u1)))
                continue
            if len(s.paused) < self.PMAX:
                yield (f"block {s.h} paused", base._replace(h=s.h + 1, paused=s.paused | {s.h},
                                                            trail=s.trail[1:] + ((0, 0),)))
            u = s.u + 1
            t = base._replace(u=u)
            ext = t.extracted + sum(a for c, sp, a in t.pend if sp <= u)
            t = t._replace(pend=tuple(p for p in t.pend if p[2] and p[1] > u), extracted=ext)
            if t.forgeH < 0:
                yield (f"block {s.h}: both systems broken", t._replace(forgeH=s.h, h=s.h + 1,
                                                                       trail=t.trail[1:] + ((0, 0),)))
                yield (f"block {s.h}: nothing", t._replace(h=s.h + 1, trail=t.trail[1:] + ((0, 0),)))
                continue
            for seq in self.moves(self.TPB):
                v, wd, labs = t, 0, []
                for a in seq:
                    if v.G + a > self.K:
                        labs.append(f"withdraws {a}: queued (worthless to the forger before the freeze)")
                        continue
                    if a <= self.tau and v.I + a <= self.Ks:
                        v = v._replace(G=v.G + a, I=v.I + a, extracted=v.extracted + a)
                        labs.append(f"withdraws {a}: immediate")
                    else:
                        m = self.maturity(v)
                        v = v._replace(G=v.G + a, pend=v.pend + ((s.h, u + m, a),))
                        labs.append(f"withdraws {a}: matures in {m}")
                    wd += a
                for x in self.XS:
                    p0 = min(x, self.kf)
                    e = max(0, min(x - p0, self.af, self.K - v.G))
                    m = self.maturity(v)
                    w = v._replace(G=v.G + e, h=s.h + 1, trail=v.trail[1:] + ((wd, e),),
                                   pend=v.pend + (((s.h, u + m, p0 + e),) if p0 + e else ()))
                    yield (f"block {s.h}: " + ", ".join(labs + [f"fee income {x}: paid {p0} + {e}, matures in {m}"]), w)

    @staticmethod
    def moves(n):
        out = [()]
        for _ in range(n):
            out = out + [m + (a,) for m in out for a in (1, 2) if len(m) < n]
        return sorted(set(out))


def max_extraction(model):
    best, seen, stack = 0, set(), list(model.init())
    while stack:
        s = stack.pop()
        if s in seen:
            continue
        seen.add(s)
        best = max(best, s.extracted)
        stack.extend(t for _, t in model.next(s))
    return best, len(seen)


CONFIGS += [
    dict(name="fee excess/0.4.2 forger as miner with pause and the trigger reading the excess: bound and K + Kf a window",
         model=lambda: FeeForger("ff/0.4.2"), expect=set()),
    dict(name="fee excess/forger, trigger reading withdrawals only (M-1 fix): bound and K + Kf a window",
         model=lambda: FeeForger("ff/fix", trigger="withdrawals"), expect=set()),
    dict(name="fee excess/0.4.3 forger (SPEC-170, SPEC-171; B is constant in this model, so the start-of-block reading equals the fix's): bound and K + Kf a window",
         model=lambda: FeeForger("ff/0.4.3", trigger="0.4.3"), expect=set()),
]


def functional_checks():
    out = []
    d42, n42 = queue_delays(FeeQueue("fq/0.4.2"))
    dfx, nfx = queue_delays(FeeQueue("fq/fix", trigger="withdrawals"))
    dst, nst = queue_delays(FeeQueue("fq/0.4.2-stuff", NA=1, NH=1, H=8))
    d1, n1 = queue_delays(FeeQueue("fq/one-small", AMTS=(1,), NH=1))
    d1f, _ = queue_delays(FeeQueue("fq/one-small-fix", AMTS=(1,), NH=1, trigger="withdrawals"))
    lim = FeeQueue("x").limit
    out.append(("fee excess/largest honest delay by entries ahead (unpaused blocks, units Wn 2, M 1)",
                all(v <= lim(k) for k, v in d42.items()) and d42.get(0) == lim(0),
                f"0.4.2: {dict(sorted(d42.items()))} (limit Wn(ahead+1)+2M: {[lim(k) for k in sorted(d42)]}); "
                f"trigger on withdrawals only: {dict(sorted(dfx.items()))}; behind a stuffer's entry: {dict(sorted(dst.items()))}; "
                f"one honest withdrawal of 1 among fee load only: 0.4.2 {dict(sorted(d1.items()))}, withdrawals-only trigger {dict(sorted(d1f.items()))}"))
    # exit delays at 0.4.3 (SPEC-170 table), units Wn 2, M 1: one honest withdrawal among fee load
    # only (any queueing is the excess's), of 7 (queued from a window's second block) and of 2
    # (never queued); then the full configuration for the bound
    rows = {}
    for lab, kw in (("of 7 alone", dict(AMTS=(7,), NH=1)), ("of 2 alone", dict(AMTS=(2,), NH=1)),
                    ("two honest", dict()), ("behind a stuffer", dict(NA=1, NH=1))):
        for trig in ("0.4.2", "0.4.3"):
            rows[(lab, trig)] = dict(sorted(classified_delays(FeeQueue(f"fq/{lab}/{trig}", trigger=trig, **kw))[0].items()))
    q = FeeQueue("x", trigger="0.4.3")
    a7, a2 = rows[("of 7 alone", "0.4.3")], rows[("of 2 alone", "0.4.3")]
    ok = (a7.get((True, False, 0)) == q.Wn - 1 + q.M and not any(k[1] for k in a7)
          and max(a2.values()) == q.M and not any(k[0] or k[1] for k in a2)
          and all(v <= q.limit(k[2]) and (not k[0] or k[2] > 0 or v <= q.Wn + 2 * q.M)
                  for r in rows.values() for k, v in r.items()))
    out.append(("fee excess/0.4.3 exit delays by (queued, doubled, ahead): excess-queued Wn-1+M, unqueued M, bound Wn(n+1)+2M",
                ok, "; ".join(f"{lab} {trig}: {r}" for (lab, trig), r in rows.items())))
    e42, s1 = max_extraction(FeeForger("ff/0.4.2"))
    efx, s2 = max_extraction(FeeForger("ff/fix", trigger="withdrawals"))
    e0, s3 = max_extraction(FeeForger("ff/nofees", XS=(0,)))
    out.append(("fee excess/no acceleration: the forger's largest extraction with the excess in the trigger, without it",
                e42 <= efx, f"trigger with excess {e42}, withdrawals only {efx}, forger paying no fees {e0} "
                            f"({s1}, {s2}, {s3} states)"))
    return out
