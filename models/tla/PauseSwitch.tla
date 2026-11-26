----------------------------- MODULE PauseSwitch -----------------------------
(* yugen-spec 0.4 §13.2.1 (SPEC-147): a held system A canary claim as a pause switch, with   *)
(* the miners' signal and cool-down of §13.3.7 and releases that clear the record. Second     *)
(* encoding of models/pauseswitch.py, state for state. Rule "fix": finding P-2's fix (a       *)
(* canary pause keeps cool_end).                                                               *)
EXTENDS Integers

CONSTANTS H, P, C, REL, BClaim, Rule

VARIABLES s
Max(a, b) == IF a > b THEN a ELSE b

Init == s = [h |-> 0, end |-> 0, cool |-> 0, csrc |-> FALSE, psrc |-> FALSE, recA |-> FALSE,
             recB |-> FALSE, frozen |-> FALSE, rel |-> 0, claims |-> 0, apaused |-> 0, refused |-> FALSE]

Claim(t, sys) ==
    LET other == IF sys = "A" THEN t.recB ELSE t.recA
        t1 == IF sys = "A" THEN [t EXCEPT !.recA = TRUE] ELSE [t EXCEPT !.recB = TRUE]
        e == Max(t1.end, t1.h + P + 1)
    IN IF other THEN [t1 EXCEPT !.frozen = TRUE]
       ELSE IF Rule = "fix" THEN [t1 EXCEPT !.end = e, !.psrc = (sys = "A")]
       ELSE [t1 EXCEPT !.end = e, !.cool = e + C, !.csrc = TRUE, !.psrc = (sys = "A")]

Signal(t) ==
    IF t.h < t.end \/ t.h >= t.cool
    THEN [t EXCEPT !.end = t.h + P, !.cool = t.h + P + C, !.csrc = FALSE, !.psrc = FALSE]
    ELSE IF t.csrc THEN [t EXCEPT !.refused = TRUE] ELSE t

Release == /\ ~s.frozen /\ s.h < H /\ s.rel < REL /\ (s.recA \/ s.recB)
           /\ s' = [s EXCEPT !.recA = FALSE, !.recB = FALSE, !.rel = @ + 1]

Block == /\ ~s.frozen /\ s.h < H
         /\ \E sig \in BOOLEAN, fa \in (IF s.recA THEN {FALSE} ELSE BOOLEAN),
               fb \in (IF BClaim /\ ~s.recB THEN BOOLEAN ELSE {FALSE}) :
              LET t1 == IF sig THEN Signal(s) ELSE s
                  t2 == IF fa /\ ~t1.frozen THEN [Claim(t1, "A") EXCEPT !.claims = @ + 1] ELSE t1
                  t3 == IF fb /\ ~t2.frozen THEN Claim(t2, "B") ELSE t2
                  t4 == IF t3.h < t3.end /\ t3.psrc /\ ~t3.frozen THEN [t3 EXCEPT !.apaused = @ + 1] ELSE t3
              IN s' = [t4 EXCEPT !.h = @ + 1]

Spec == Init /\ [][Release \/ Block]_s

SingleClaimNeverFreezes == ~s.frozen \/ (s.recA /\ s.recB)
AttackerPauseBounded == s.claims <= s.rel + 1 /\ s.apaused <= (P + 1) * s.claims
NoSignalRefusedByCanaryCooldown == ~s.refused
=============================================================================
