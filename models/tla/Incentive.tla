----------------------------- MODULE Incentive -----------------------------
(* R-15: does firing the canary root at once pay a forger more than stealing first?       *)
(* Second encoding of models/incentive.py, state for state. Spec = TRUE is spec 0.3: the   *)
(* bounty output paid at once, the rest from settlement surplus net of the over-claim      *)
(* (finding I-1); Spec = FALSE is the fix: the whole bounty Ob in the settlement, from an  *)
(* output outside the pool, net of Lambda times what the forger took.                      *)
EXTENDS Integers, TLC

CONSTANTS Ks, K, O, E, Ob, Lambda, N, U1, Spec03

VARIABLES w, U, T, mat, done, pay
vars == <<w, U, T, mat, done, pay>>

Max(a, b) == IF a > b THEN a ELSE b
Min(a, b) == IF a < b THEN a ELSE b
FirePay(t, u) == IF Spec03 THEN t + O + Min(Max(0, (E - O) - Max(0, t - u)), Max(0, u - t))
                 ELSE t + Max(0, Ob - Lambda * t)

Init == w = 0 /\ U \in {0, U1} /\ T = 0 /\ mat = 0 /\ done = FALSE /\ pay = 0

OtherFreeze == ~done /\ done' = TRUE /\ pay' = T /\ mat' = 0 /\ UNCHANGED <<w, U, T>>
Fire == ~done /\ w < N /\ done' = TRUE /\ pay' = FirePay(T + mat, U) /\ T' = T + mat /\ mat' = 0 /\ UNCHANGED <<w, U>>
Steal == ~done /\ w < N /\ w' = w + 1 /\ T' = T + mat + Ks /\ mat' = K - Ks /\ UNCHANGED <<U, done, pay>>
Wait == ~done /\ w < N /\ w' = w + 1 /\ T' = T + mat /\ mat' = 0 /\ UNCHANGED <<U, done, pay>>

Spec == Init /\ [][OtherFreeze \/ Fire \/ Steal \/ Wait]_vars

FiringAtOnceIsBest == ~done \/ pay <= FirePay(0, U)
=============================================================================
