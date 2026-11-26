----------------------------- MODULE FeeIncentive -----------------------------
(* Finding O-5: under one fee budget Kf per window (yugen-spec 0.4 §13.3.5) the miner of a    *)
(* window's first block can pay itself Kf of fee income from its own notes (paid back to it as *)
(* the miner, at the cost of the reserve share) and leave every later miner of the window      *)
(* nothing for the Yugen transfers it includes. KfMode "block" is the fix (each block's own    *)
(* budget floor(Kf / Wn)). Second encoding of models/fees.py class FeeIncentive.              *)
EXTENDS Integers

CONSTANTS Kf, Wn, Honest, SelfFees, KfMode

VARIABLES j, fw, worst
Kfb == Kf \div Wn
Min(a, b) == IF a < b THEN a ELSE b

Init == j = 0 /\ fw = 0 /\ worst = -1
Next == /\ j < Wn
        /\ \E sf \in (IF j = 0 THEN SelfFees ELSE {0}) :
             LET x == Honest + sf
                 p == IF KfMode = "window" THEN Min(x, Kf - fw) ELSE Min(x, Kfb)
                 ok == p >= Min(x, Kfb)
             IN /\ j' = j + 1 /\ fw' = fw + p
                /\ worst' = IF ok \/ worst >= 0 THEN worst ELSE j
Spec == Init /\ [][Next]_<<j, fw, worst>>
EveryMinerPaidItsShare == worst < 0
=============================================================================
