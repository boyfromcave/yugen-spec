----------------------------- MODULE FeeLoad -----------------------------
(* yugen-spec 0.4.1 re-check, question (a): the inclusion incentive under uneven honest load   *)
(* with a fee-recycling miner in any block. One window of Wn blocks; block j carries honest     *)
(* fee income in 0..HMax and its miner adds 0..SMax of its own. Rule "window": 0.4's one budget *)
(* Kf (F_w); "block": 0.4.1's min(x, floor(Kf / Wn)) (SPEC-156). Second encoding of            *)
(* models/fees.py class FeeLoad, state for state.                                              *)
EXTENDS Integers

CONSTANTS Kf, Wn, HMax, SMax, Rule

VARIABLES j, fw, fw0, badIndep, badGain, badOthers
vars == <<j, fw, fw0, badIndep, badGain, badOthers>>
Kfb == Kf \div Wn
Min(a, b) == IF a < b THEN a ELSE b
Pay(x, f) == IF Rule = "window" THEN Min(x, Kf - f) ELSE Min(x, Kfb)

Init == j = 0 /\ fw = 0 /\ fw0 = 0 /\ badIndep = FALSE /\ badGain = FALSE /\ badOthers = FALSE
Next == /\ j < Wn
        /\ \E hh \in 0..HMax, sf \in 0..SMax :
             LET p == Pay(hh + sf, fw)
                 pOwn0 == Pay(hh, fw)
                 pCf == Pay(hh, fw0)
             IN /\ j' = j + 1 /\ fw' = fw + p /\ fw0' = fw0 + pCf
                /\ badIndep' = (badIndep \/ p # Min(hh + sf, Kfb))
                /\ badGain' = (badGain \/ p - pOwn0 > sf)
                /\ badOthers' = (badOthers \/ (sf = 0 /\ p < pCf))
Spec == Init /\ [][Next]_vars

PaidIndependentOfOtherBlocks == ~badIndep
RecyclerNeverGains == ~badGain
OthersNeverLose == ~badOthers
=============================================================================
