"""PauseSwitch: a precomputed single-system canary claim held as a switch, yugen-spec 0.4
§13.2.1 (SPEC-147, review N1), §13.3.7 (canary pause, miners' signal), §13.3.8 (frozen mode).

The attacker holds a system A canary claim it can fire in any block it chooses (an `E_A`
collision, about 2^128 work offline, then free); it cannot claim system B. Optionally a second
party holds a genuine system B claim (`bclaim`). Each system's claim is accepted once until a
release clears the record (a release that replaces the system; at most REL releases). Miners
may signal a halt in any block (the coinbase tag, with HALT_SIGNAL_NEED met, abstracted to one
choice per block). Rules per block h, §13.3.7: a signal renews a running pause (end = h + P)
or starts one if h >= cool_end; cool_end = end + C. A single-system claim accepted at h, unless
the other system's break stands (then frozen mode), sets end = max(end, h + P + 1) and
cool_end = end + C whatever the cool-down.

Rules:
  rule="0.4"   as above
  rule="fix"   finding P-2's fix: a canary pause leaves cool_end as it was (cool_end =
               max(cool_end, the end of any pause the miners started or renewed))
Properties:
  SingleClaimNeverFreezes        frozen only when both systems' claims were accepted
  AttackerPauseBounded           blocks paused by the attacker's claims alone (no miners' signal
                                 since) are at most (P + 1) per accepted claim, and claims are at
                                 most one per system per release epoch
  NoSignalRefusedByCanaryCooldown a miners' signal is never refused by a cool-down that only a
                                 canary pause set
"""

from typing import NamedTuple


class PS(NamedTuple):
    h: int
    end: int
    cool: int
    csrc: bool        # cool_end was last set by a canary pause
    psrc: bool        # the running pause was last extended by a canary claim
    recA: bool
    recB: bool
    frozen: bool
    rel: int
    claims: int       # accepted attacker claims
    apaused: int      # blocks paused by the attacker's claim alone
    refused: bool


class PauseSwitch:
    def __init__(self, name, *, H=9, P=2, C=2, REL=1, bclaim=False, rule="0.4"):
        self.name, self.H, self.P, self.C, self.REL, self.bclaim, self.rule = name, H, P, C, REL, bclaim, rule
        self.invariants = [
            ("SingleClaimNeverFreezes", lambda s: not s.frozen or (s.recA and s.recB)),
            ("AttackerPauseBounded", lambda s: s.claims <= s.rel + 1 and s.apaused <= (self.P + 1) * s.claims),
            ("NoSignalRefusedByCanaryCooldown", lambda s: not s.refused),
        ]

    def init(self):
        yield PS(0, 0, 0, False, False, False, False, False, 0, 0, 0, False)

    def show(self, s):
        return (f"h={s.h} pause_end={s.end} cool_end={s.cool} (set by a canary: {s.csrc}) "
                f"A_recorded={s.recA} B_recorded={s.recB} frozen={s.frozen} releases={s.rel} "
                f"attacker_claims={s.claims} attacker_paused_blocks={s.apaused} signal_refused={s.refused}")

    def claim(self, s, h, system):
        rec_other = s.recB if system == "A" else s.recA
        s = s._replace(**{f"rec{system}": True})
        if rec_other:
            return s._replace(frozen=True), "FREEZE"
        end = max(s.end, h + self.P + 1)
        if self.rule == "fix":
            return s._replace(end=end, psrc=system == "A"), "canary pause (cool_end kept)"
        return s._replace(end=end, cool=end + self.C, csrc=True, psrc=system == "A"), "canary pause"

    def next(self, s):
        if s.frozen or s.h >= self.H:
            return
        h = s.h
        if s.rel < self.REL and (s.recA or s.recB):
            yield ("Release: the broken system replaced, the record cleared",
                   s._replace(recA=False, recB=False, rel=s.rel + 1))
        for sig in (False, True):
            for fa in ((False, True) if not s.recA else (False,)):
                for fb in ((False, True) if (self.bclaim and not s.recB) else (False,)):
                    t, lab = s, []
                    if sig:
                        if h < t.end:
                            t = t._replace(end=h + self.P, cool=h + self.P + self.C, csrc=False, psrc=False)
                            lab.append("miners renew the pause")
                        elif h >= t.cool:
                            t = t._replace(end=h + self.P, cool=h + self.P + self.C, csrc=False, psrc=False)
                            lab.append("miners start a pause")
                        else:
                            lab.append("miners signal: refused (cool-down)")
                            if t.csrc:
                                t = t._replace(refused=True)
                    for sysn, fire in (("A", fa), ("B", fb)):
                        if fire and not t.frozen:
                            t, l = self.claim(t, h, sysn)
                            if sysn == "A":
                                t = t._replace(claims=t.claims + 1)
                            lab.append(f"system {sysn} claim: {l}")
                    if h < t.end and t.psrc and not t.frozen:
                        t = t._replace(apaused=t.apaused + 1)
                    yield (f"Block {h}: " + (", ".join(lab) or "-") + (" (paused)" if h < t.end else ""),
                           t._replace(h=h + 1))


CONFIGS = [
    dict(name="pause switch/0.4: a held system A claim pauses, never freezes; one pause per release epoch; the cool-down it sets refuses miners (P-2)",
         model=lambda: PauseSwitch("pause/0.4"), expect={"NoSignalRefusedByCanaryCooldown"}),
    dict(name="pause switch/0.4 with a genuine system B claim: the held A claim freezes once B stands",
         model=lambda: PauseSwitch("pause/0.4-B", bclaim=True, H=7), expect={"NoSignalRefusedByCanaryCooldown"}),
    dict(name="pause switch/P-2 fix: a canary pause keeps cool_end",
         model=lambda: PauseSwitch("pause/fix", rule="fix"), expect=set()),
    dict(name="pause switch/P-2 fix with a genuine system B claim",
         model=lambda: PauseSwitch("pause/fix-B", rule="fix", bclaim=True, H=7), expect=set()),
]


# ==========================================================================================
# yugen-spec 0.4.1 SPEC-162 (question (c) of the 0.4.1 re-check): the switch per release, and
# what happens when the release rule is not followed.
#
# The attacker holds NH precomputed system A claims, all computed before the first release (an
# E_A collision each), each for an anchor height it chose then: a claim is valid in a block at
# height y only if 1 <= y - a <= WA (§8.1; its transfer hash covers anchor_height, §7.3) and,
# under the release rule, only under the BRANCH_ID or transport it was computed for (epoch 0).
# A claim once accepted is public: anyone may submit it again while it is valid (no nullifier
# is recorded for a claim, which is not applied). A second party may hold a genuine system B
# claim, computed afresh in each epoch (bclaim). A release replaces system A (clears A's record,
# epoch + 1), at most REL of them. The miners' signal is left out (P-2 is closed separately);
# the canary pause is 0.4.1's (cool_end kept).
#
#   rule="follow"       SPEC-162: the release changes A's transport or BRANCH_ID; a claim
#                       computed in epoch e is valid only in epoch e
#   rule="ignore"       the release keeps both: claims of every epoch stay valid
#   rule="anchorfloor"  a candidate consensus enforcement: a claim's anchor height must be at or
#                       above the height at which A's record was last cleared (it fails: a held
#                       claim can carry a future anchor height)
# Properties:
#   NoStaleClaimAccepted      no claim is accepted in an epoch after the one it was computed in
#   NoFreezeFromStaleClaim    a freeze needs both systems' claims of the current epoch
#   PausesWithinWork          canary pauses from A claims are at most the claims computed for
#                             the epoch they fire in (one per epoch at most), replays included
# ==========================================================================================

class PR(NamedTuple):
    h: int
    end: int
    recA: bool
    recB: bool
    stale_rec: bool     # A's record was set by a stale claim
    frozen: bool
    epoch: int
    clear_h: int        # height at which A's record was last cleared
    held: frozenset     # anchor heights of the attacker's unfired claims (epoch 0)
    fired: frozenset    # (anchor, epoch computed) of accepted claims: public, replayable
    stale: int          # claims accepted after the epoch they were computed in
    stale_freeze: bool
    pauses: int         # canary pauses started by A claims (attacker's or replays)


class ReleaseRule:
    def __init__(self, name, *, H=8, P=1, WA=2, NH=2, REL=2, bclaim=False, rule="follow"):
        self.name, self.H, self.P, self.WA, self.NH, self.REL = name, H, P, WA, NH, REL
        self.bclaim, self.rule = bclaim, rule
        self.invariants = [
            ("NoStaleClaimAccepted", lambda s: s.stale == 0),
            ("NoFreezeFromStaleClaim", lambda s: not s.stale_freeze),
            # computed claims for epoch e: NH in epoch 0, none later (the attacker's work is spent before)
            ("PausesWithinWork", lambda s: s.pauses <= min(self.NH, 1)),
        ]

    def init(self):
        import itertools
        hs = range(self.H)
        for k in range(1, self.NH + 1):
            for c in itertools.combinations(hs, k):
                yield PR(0, 0, False, False, False, False, 0, 0, frozenset(c), frozenset(), 0, False, 0)

    def show(self, s):
        return (f"h={s.h} pause_end={s.end} A_recorded={s.recA} (stale: {s.stale_rec}) B_recorded={s.recB} "
                f"frozen={s.frozen} epoch={s.epoch} A_cleared_at={s.clear_h} held_anchors={sorted(s.held)} "
                f"public_claims={sorted(s.fired)} stale_accepted={s.stale} A_pauses={s.pauses}")

    def valid(self, s, a, e, y):
        if not (1 <= y - a <= self.WA) or s.recA:
            return False
        if self.rule == "follow":
            return e == s.epoch
        if self.rule == "anchorfloor":
            return a >= s.clear_h
        return True

    def accept_a(self, s, a, e, y, lab):
        stale = e < s.epoch
        t = s._replace(recA=True, stale_rec=stale, fired=s.fired | {(a, e)}, stale=s.stale + stale)
        if t.recB:
            return t._replace(frozen=True, stale_freeze=stale), lab + ": FREEZE"
        return t._replace(end=max(t.end, y + self.P + 1), pauses=t.pauses + 1), lab + ": canary pause"

    def next(self, s):
        if s.frozen or s.h >= self.H:
            return
        y = s.h
        if s.epoch < self.REL and s.recA:
            yield (f"Release at {y}: system A replaced, its record cleared",
                   s._replace(recA=False, stale_rec=False, epoch=s.epoch + 1, clear_h=y))
        # the block: at most one A claim (the attacker's held one, or a replay), optionally B's
        opts = [(None, "-")]
        for a in sorted(s.held):
            if self.valid(s, a, 0, y):
                opts.append(((a, 0, True), f"the attacker fires its claim anchored at {a}"))
        for (a, e) in sorted(s.fired):
            if self.valid(s, a, e, y):
                opts.append(((a, e, False), f"anyone replays the public claim anchored at {a} (epoch {e})"))
        for o, lab in opts:
            for fb in ((False, True) if (self.bclaim and not s.recB) else (False,)):
                t, labs = s, []
                if fb:
                    t = t._replace(recB=True)
                    labs.append("a genuine system B claim")
                    if t.recA:
                        t = t._replace(frozen=True, stale_freeze=t.stale_rec)
                        labs[-1] += ": FREEZE"
                    else:
                        t = t._replace(end=max(t.end, y + self.P + 1))
                if o is not None and not t.frozen:
                    a, e, own = o
                    if own:
                        t = t._replace(held=t.held - {a})
                    t, l = self.accept_a(t, a, e, y, lab)
                    labs.append(l)
                yield (f"Block {y}: " + (", ".join(labs) or "-") + (" (paused)" if y < t.end else ""),
                       t._replace(h=y + 1))


CONFIGS += [
    dict(name="pause switch/0.4.1 SPEC-162 followed: a release kills every held claim",
         model=lambda: ReleaseRule("release/follow", rule="follow"), expect=set()),
    dict(name="pause switch/0.4.1 SPEC-162 followed, with a genuine system B claim",
         model=lambda: ReleaseRule("release/follow-B", rule="follow", bclaim=True, H=7), expect=set()),
    dict(name="pause switch/release rule not followed: held and replayed claims fire after the release (R-1)",
         model=lambda: ReleaseRule("release/ignore", rule="ignore"),
         expect={"NoStaleClaimAccepted", "PausesWithinWork"}),
    dict(name="pause switch/release rule not followed, with a genuine B claim: a stale A claim freezes the pool (R-1)",
         model=lambda: ReleaseRule("release/ignore-B", rule="ignore", bclaim=True, H=7),
         expect={"NoStaleClaimAccepted", "PausesWithinWork", "NoFreezeFromStaleClaim"}),
    dict(name="pause switch/anchor-height floor as the enforcement: insufficient (future anchors)",
         model=lambda: ReleaseRule("release/anchorfloor", rule="anchorfloor", bclaim=True, H=7),
         expect={"NoStaleClaimAccepted", "PausesWithinWork", "NoFreezeFromStaleClaim"}),
]
