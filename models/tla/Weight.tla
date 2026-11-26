------------------------------ MODULE Weight ------------------------------
(* Spec 0.3 §16.2 block weight W1 to W5 with the leaf reservation. A miner adds bundles   *)
(* (bytes, proof bytes) and possibly a recursion canary claim. Second encoding of          *)
(* models/weight.py, state for state. Fix = FALSE is spec 0.3 (findings W-1, W-2).        *)
EXTENDS Integers, TLC

CONSTANTS BB, W, LR, PM, LB, LP, Fix

\* the bundle shapes and the recursion claim of models/weight.py: <<bytes, proof bytes>>
Menu == {<<6, 4>>, <<10, 2>>, <<3, 14>>}
RClaim == <<1, 14>>

VARIABLES bb, bw, rc
vars == <<bb, bw, rc>>

\* the block's bundle part plus tx (<<bytes, proof bytes>>) of kind "bundle" or "rc", with
\* leaf transactions of lb bytes and lw weight beside it
Ok(sbb, sbw, tx, kind, lb, lw) ==
    LET nb == sbb + tx[1] nw == sbw + tx[1] + tx[2] IN
    /\ tx[2] <= PM
    /\ nb + lb <= BB
    /\ nw + lw <= W
    /\ ~(kind = "rc" /\ ~Fix /\ tx[1] + tx[2] > LR)
    /\ lw <= LR
    /\ nw <= W - LR
    /\ ~(Fix /\ nb > BB - LB)

Init == bb = 0 /\ bw = 0 /\ rc = FALSE

AddBundle == \E tx \in Menu : Ok(bb, bw, tx, "bundle", 0, 0) /\ bb' = bb + tx[1] /\ bw' = bw + tx[1] + tx[2] /\ UNCHANGED rc
AddClaim == ~rc /\ Ok(bb, bw, RClaim, "rc", 0, 0) /\ bb' = bb + RClaim[1] /\ bw' = bw + RClaim[1] + RClaim[2] /\ rc' = TRUE

Spec == Init /\ [][AddBundle \/ AddClaim]_vars

LeafStillFits == Ok(bb, bw, <<0, 0>>, "bundle", LB, LB + LP)
RecursionClaimIncludable == bb >= 0 => Ok(0, 0, RClaim, "rc", 0, 0)   \* a state formula, so TLC reports it as an invariant
=============================================================================
