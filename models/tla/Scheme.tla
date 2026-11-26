----------------------------- MODULE Scheme -----------------------------
(* yugen-spec 0.4 §11.1.1 PC-1 and §19 items 4 and 6 (SPEC-150): scheme 0x02 enabled at H2  *)
(* with scheme 0x01 live, scheme 0x01 to mode 1 at D2. Second encoding of models/scheme.py,  *)
(* state for state. Mode(h, s) = -1: no byte of scheme s accepted at h. NotesLeaveByProof is *)
(* the Python AG EF goal in its closed form here: heights only advance and a note of a scheme *)
(* with a live mode can always be spent, so the goal holds iff every unspent note's scheme   *)
(* has a live mode at some height from h to H.                                                *)
EXTENDS Integers

CONSTANTS H, H2, D2, Rule, Careless

VARIABLES h, notes
vars == <<h, notes>>

Circuits == {<<1, 0>>, <<1, 1>>, <<2, 0>>, <<2, 1>>}
Mode(t, s) == IF s = 2 THEN (IF t < H2 THEN -1 ELSE 0)
              ELSE IF Rule = "one-mode" THEN (IF t < D2 THEN 0 ELSE -1)
              ELSE IF t < D2 THEN 0 ELSE 1
Byte(c) == c[2] + 2 * (c[1] - 1)
Accepted(t, c, flag, byte) ==
    LET m == Mode(t, flag) IN
    /\ m >= 0
    /\ IF Rule = "from-proof" THEN byte \in {2 * (flag - 1), 2 * (flag - 1) + 1} ELSE byte = m + 2 * (flag - 1)
    /\ byte = Byte(c)

Init == h = 0 /\ notes = <<0, 0>>

Advance == h < H /\ h' = h + 1 /\ UNCHANGED notes
Pay == \E sc \in {1, 2} :
         /\ notes[sc] = 0
         /\ IF sc = 1 THEN h < D2 ELSE (h >= H2 \/ Careless)
         /\ notes' = [notes EXCEPT ![sc] = 1] /\ UNCHANGED h
Spend == \E sc \in {1, 2} :
           LET m == Mode(h, sc) IN
           /\ notes[sc] = 1 /\ m >= 0 /\ Accepted(h, <<sc, m>>, sc, m + 2 * (sc - 1))
           /\ notes' = [notes EXCEPT ![sc] = 0] /\ UNCHANGED h

Spec == Init /\ [][Advance \/ Pay \/ Spend]_vars

NoCrossSchemeAcceptance ==
    \A c \in Circuits, flag \in {1, 2}, byte \in 0..3 :
        Accepted(h, c, flag, byte) => (c[1] = flag /\ c[2] = Mode(h, flag))
OwnerCanProve == \A sc \in {1, 2} : notes[sc] = 1 => Mode(h, sc) >= 0
NotesLeaveByProof == \A sc \in {1, 2} : notes[sc] = 1 => \E t \in h..H : Mode(t, sc) >= 0
=============================================================================
