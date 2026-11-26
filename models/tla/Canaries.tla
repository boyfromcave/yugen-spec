----------------------------- MODULE Canaries -----------------------------
(* Spec 0.3 canaries: root (§13.2), single-system A and B (§13.2.1, canary pause),        *)
(* recursion RA and RB (§13.2.2, bundle-only halt §13.3.11), bounty claims (§13.3.4).      *)
(* The adversary's capability is any subset of {leafA, leafB, recA, recB}. Second encoding *)
(* of models/canaries.py, state for state. PairFreezes = FALSE is spec 0.3 (a second       *)
(* single-system claim only pauses, finding K-1); TRUE is the fix.                         *)
EXTENDS Integers, Sequences, FiniteSets, TLC

CONSTANTS P, C, Horizon, PairFreezes

VARIABLES h, broken, fired, pend, cool, halt, frozen, bclaims, paid, forged, bad, earlyPay
vars == <<h, broken, fired, pend, cool, halt, frozen, bclaims, paid, forged, bad, earlyPay>>

Caps == {"leafA", "leafB", "recA", "recB"}
Can(b, x) == CASE x = "root" -> {"leafA", "leafB"} \subseteq b
             [] x = "A" -> "leafA" \in b [] x = "B" -> "leafB" \in b
             [] x = "RA" -> "recA" \in b [] x = "RB" -> "recB" \in b
Max(a, b2) == IF a > b2 THEN a ELSE b2

Init == /\ h = 0 /\ broken \in SUBSET Caps /\ fired = {} /\ pend = 0 /\ cool = 0
        /\ halt = FALSE /\ frozen = FALSE /\ bclaims = <<>> /\ paid = FALSE
        /\ forged = FALSE /\ bad = FALSE /\ earlyPay = FALSE

Empty == /\ h < Horizon \/ h < pend
         /\ h' = h + 1
         /\ UNCHANGED <<broken, fired, pend, cool, halt, frozen, bclaims, paid, forged, bad, earlyPay>>

Fire == /\ h < Horizon /\ ~frozen
        /\ \E x \in {"root", "A", "B", "RA", "RB"} :
             /\ x \notin fired /\ Can(broken, x)
             /\ fired' = fired \cup {x} /\ bclaims' = Append(bclaims, x) /\ h' = h + 1
             /\ LET other == IF x = "A" THEN "B" ELSE "A"
                    single == x \in {"A", "B"}
                    toFreeze == x = "root" \/ (single /\ PairFreezes /\ other \in fired)
                    toPause == single /\ ~toFreeze
                    ne == Max(pend, h + P + 1)
                IN /\ frozen' = toFreeze
                   /\ pend' = IF toPause THEN ne ELSE pend
                   /\ cool' = IF toPause THEN ne + C ELSE cool
                   /\ halt' = (halt \/ x \in {"RA", "RB"})
             /\ UNCHANGED <<broken, paid, forged, bad, earlyPay>>

ForgeLeaf == /\ h < Horizon /\ ~frozen /\ h >= pend
             /\ {"leafA", "leafB"} \subseteq broken
             /\ forged' = TRUE
             /\ bad' = (bad \/ "root" \in fired \/ {"A", "B"} \subseteq fired)
             /\ h' = h + 1
             /\ UNCHANGED <<broken, fired, pend, cool, halt, frozen, bclaims, paid, earlyPay>>

ForgeBundle == /\ h < Horizon /\ ~frozen /\ h >= pend /\ ~halt
               /\ ("recA" \in broken \/ "leafA" \in broken) /\ ("recB" \in broken \/ "leafB" \in broken)
               /\ forged' = TRUE
               /\ bad' = (bad \/ "root" \in fired \/ (fired \cap {"A", "RA"} # {} /\ fired \cap {"B", "RB"} # {}))
               /\ h' = h + 1
               /\ UNCHANGED <<broken, fired, pend, cool, halt, frozen, bclaims, paid, earlyPay>>

Settle == /\ h < Horizon /\ frozen /\ Len(bclaims) > 0 /\ ~paid
          /\ paid' = TRUE /\ earlyPay' = (earlyPay \/ ~frozen) /\ h' = h + 1
          /\ UNCHANGED <<broken, fired, pend, cool, halt, frozen, bclaims, forged, bad>>

Next == Empty \/ Fire \/ ForgeLeaf \/ ForgeBundle \/ Settle
Spec == Init /\ [][Next]_vars

NoForgeryOnceCanariesShowIt == ~bad
NoCanaryWithoutItsBreak == \A x \in fired : Can(broken, x)
BountyClaimPaidOnlyInSettlement == ~earlyPay
=============================================================================
