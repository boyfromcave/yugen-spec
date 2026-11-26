----------------------------- MODULE ReleaseRule -----------------------------
(* yugen-spec 0.4.1 SPEC-162: the pause switch per release, and what happens when the release *)
(* rule is not followed. The attacker holds NH precomputed system A claims (epoch 0), each for  *)
(* an anchor height chosen in advance (valid in a block at y when 1 <= y - a <= WA); accepted   *)
(* claims are public and anyone may replay them; a genuine system B claim optionally; releases  *)
(* replace system A (clear its record, epoch + 1). Rule "follow": a claim is valid only in the  *)
(* epoch it was computed for (transport or BRANCH_ID changed); "ignore": in every epoch;        *)
(* "anchorfloor": its anchor at or above the height of the last clear. Second encoding of        *)
(* models/pauseswitch.py class ReleaseRule, state for state.                                     *)
EXTENDS Integers, FiniteSets

CONSTANTS H, P, WA, NH, REL, BClaim, Rule

VARIABLES s
Max(a, b) == IF a > b THEN a ELSE b

Init == \E c \in SUBSET (0..(H - 1)) :
          /\ 1 <= Cardinality(c) /\ Cardinality(c) <= NH
          /\ s = [h |-> 0, end |-> 0, recA |-> FALSE, recB |-> FALSE, staleRec |-> FALSE, frozen |-> FALSE,
                  epoch |-> 0, clearH |-> 0, held |-> c, fired |-> {}, stale |-> 0, staleFreeze |-> FALSE,
                  pauses |-> 0]

Valid(t, a, e, y) ==
    /\ 1 <= y - a /\ y - a <= WA /\ ~t.recA
    /\ CASE Rule = "follow" -> e = t.epoch
         [] Rule = "anchorfloor" -> a >= t.clearH
         [] OTHER -> TRUE

AcceptA(t, a, e, y) ==
    LET st == e < t.epoch
        t1 == [t EXCEPT !.recA = TRUE, !.staleRec = st, !.fired = @ \cup {<<a, e>>},
                        !.stale = @ + (IF st THEN 1 ELSE 0)]
    IN IF t1.recB THEN [t1 EXCEPT !.frozen = TRUE, !.staleFreeze = st]
       ELSE [t1 EXCEPT !.end = Max(@, y + P + 1), !.pauses = @ + 1]

Release == /\ ~s.frozen /\ s.h < H /\ s.epoch < REL /\ s.recA
           /\ s' = [s EXCEPT !.recA = FALSE, !.staleRec = FALSE, !.epoch = @ + 1, !.clearH = s.h]

\* an option: <<anchor, epoch computed, the attacker's own held claim?>>, or <<>> for none
Opts == {<<>>} \cup {<<a, 0, TRUE>> : a \in {x \in s.held : Valid(s, x, 0, s.h)}}
               \cup {<<p[1], p[2], FALSE>> : p \in {q \in s.fired : Valid(s, q[1], q[2], s.h)}}

Block == /\ ~s.frozen /\ s.h < H
         /\ \E o \in Opts, fb \in (IF BClaim /\ ~s.recB THEN BOOLEAN ELSE {FALSE}) :
              LET y == s.h
                  t1 == IF fb THEN (IF s.recA THEN [s EXCEPT !.recB = TRUE, !.frozen = TRUE, !.staleFreeze = s.staleRec]
                                    ELSE [s EXCEPT !.recB = TRUE, !.end = Max(@, y + P + 1)])
                        ELSE s
                  t2 == IF o # <<>> /\ ~t1.frozen
                        THEN AcceptA(IF o[3] THEN [t1 EXCEPT !.held = @ \ {o[1]}] ELSE t1, o[1], o[2], y)
                        ELSE t1
              IN s' = [t2 EXCEPT !.h = @ + 1]

Spec == Init /\ [][Release \/ Block]_s

NoStaleClaimAccepted == s.stale = 0
NoFreezeFromStaleClaim == ~s.staleFreeze
PausesWithinWork == s.pauses <= IF NH < 1 THEN NH ELSE 1
=============================================================================
