"""Scheme: enabling signature scheme 0x02 with scheme 0x01 still live, yugen-spec 0.4 §11.1,
§11.1.1 PC-1, §19 items 4 and 6 (SPEC-150), §13.2.1 (canary claims per scheme).

Heights 0..H. Scheme 0x02 is accepted from H2 (`auth_mode[2] = 0`); at the migration deadline D2
consensus sets `auth_mode[1] = 1` and leaves `auth_mode[2] = 0`. A leaf proof is made in one
circuit (scheme s, mode m), whose mode byte is `m + 2(s - 1)`; it verifies only against that
circuit (A-3's identifiers differ). A presentation is (circuit, flag SCHEME2 or not, the mode byte
it carries). Owners hold the Falcon key (mode 0) and the recovery key (mode 1) of every address.

Rules:
  rule="0.4"        SPEC-150: one consensus mode per scheme; PC-1 checks P8 = auth_mode[scheme]
                    + 2(scheme - 1) for the flag's scheme, and the circuit by that byte
  rule="one-mode"   0.4 before SPEC-150 (review S1): one consensus mode; at D2 scheme 0x01's
                    mode 0 is retired while the one mode stays 0 for scheme 0x02, so PC-1 has
                    no byte left for scheme 0x01
  rule="from-proof" PC-1 taken from the proof's own byte (R-29's wrapper defect)
  careless=True     a sender pays a scheme-0x02 address before H2 (the sender rule of §19 item
                    6 not followed; consensus cannot see an output's scheme)
Properties:
  NoCrossSchemeAcceptance  every accepted presentation is a proof of the flag's scheme, in that
                           scheme's consensus mode (all 4 circuits x 2 flags x 4 bytes, every height)
  OwnerCanProve            every unspent note has a live circuit of its scheme its owner can use
  NotesLeaveByProof (AG EF) every note can still leave by a proof-based spend (exit not counted)
"""

from typing import NamedTuple

CIRCUITS = [(1, 0), (1, 1), (2, 0), (2, 1)]


class SS(NamedTuple):
    h: int
    notes: tuple      # unspent notes per scheme: (n1, n2), each 0 or 1


class Scheme:
    def __init__(self, name, *, H=6, H2=2, D2=4, rule="0.4", careless=False):
        self.name, self.H, self.H2, self.D2, self.rule, self.careless = name, H, H2, D2, rule, careless
        self.invariants = [("NoCrossSchemeAcceptance", self.no_cross), ("OwnerCanProve", self.can_prove)]
        self.goals = [("NotesLeaveByProof", lambda s: s.notes == (0, 0))]

    def mode(self, h, s):
        """The consensus mode of scheme s at height h; None: no byte of s is accepted."""
        if s == 2:
            return None if h < self.H2 else 0
        if self.rule == "one-mode":
            return 0 if h < self.D2 else None
        return 0 if h < self.D2 else 1

    def accepted(self, h, circ, flag, byte):
        m = self.mode(h, flag)
        if m is None:
            return False
        if self.rule == "from-proof":
            ok = byte in (2 * (flag - 1), 2 * (flag - 1) + 1)
        else:
            ok = byte == m + 2 * (flag - 1)
        return ok and byte == circ[1] + 2 * (circ[0] - 1)

    def no_cross(self, s):
        for c in CIRCUITS:
            for flag in (1, 2):
                for byte in range(4):
                    if self.accepted(s.h, c, flag, byte) and (c[0] != flag or c[1] != self.mode(s.h, flag)):
                        return False
        return True

    def can_prove(self, s):
        return all(self.mode(s.h, sc) is not None for sc in (1, 2) if s.notes[sc - 1])

    def init(self):
        yield SS(0, (0, 0))

    def show(self, s):
        return (f"h={s.h} H2={self.H2} D2={self.D2} modes=(scheme1: {self.mode(s.h, 1)}, scheme2: "
                f"{self.mode(s.h, 2)}) unspent notes (scheme1, scheme2)={s.notes}")

    def next(self, s):
        if s.h < self.H:
            yield (f"Block {s.h + 1}", s._replace(h=s.h + 1))
        for sc in (1, 2):
            i = sc - 1
            # a sender pays an address of scheme sc: wallet rule, the scheme accepted for new
            # notes at the height (0x01 before D2, 0x02 from H2)
            new_ok = (s.h < self.D2) if sc == 1 else (s.h >= self.H2 or self.careless)
            if not s.notes[i] and new_ok:
                yield (f"Pay a scheme-{sc} address", s._replace(notes=s.notes[:i] + (1,) + s.notes[i + 1:]))
            # the owner spends it by a proof in its scheme's consensus mode
            m = self.mode(s.h, sc)
            if s.notes[i] and m is not None and self.accepted(s.h, (sc, m), sc, m + 2 * (sc - 1)):
                yield (f"Spend the scheme-{sc} note in mode {m}",
                       s._replace(notes=s.notes[:i] + (0,) + s.notes[i + 1:]))


CONFIGS = [
    dict(name="scheme/0.4 (SPEC-150): per-scheme modes, scheme 0x02 enabled at H2, 0x01 to mode 1 at D2",
         model=lambda: Scheme("scheme/0.4"), expect=set()),
    dict(name="scheme/one consensus mode (before SPEC-150, review S1): scheme 0x01 notes left only by the exit",
         model=lambda: Scheme("scheme/one-mode", rule="one-mode"), expect={"OwnerCanProve", "NotesLeaveByProof"}),
    dict(name="scheme/PC-1 from the proof's byte (R-29): a mode-1 proof accepted while mode 0 is in force",
         model=lambda: Scheme("scheme/from-proof", rule="from-proof"), expect={"NoCrossSchemeAcceptance"}),
    dict(name="scheme/0.4 with a sender paying scheme 0x02 before H2: stranded until H2, never for good",
         model=lambda: Scheme("scheme/careless", careless=True), expect={"OwnerCanProve"}),
]
